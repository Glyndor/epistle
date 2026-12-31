//! The free-busy scan: reading a calendar's events and turning their
//! occurrences into busy periods, with a bound on the work one request may
//! cause.
//!
//! A request is refused (`BusyError::TooMuchWork`, answered `403` with
//! `DAV:number-of-matches-within-limits`) rather than answered with a partial
//! picture, because a free-busy answer that silently omits busy time reads as
//! free time. The same holds for an event, or its `VTIMEZONE`, that repeats by
//! a rule this server does not evaluate (`403`) and for a calendar that cannot
//! be read (`500`).
//! The bounds are [`MAX_WINDOW_SECS`] (how wide the range may be),
//! [`MAX_ITEMS`] (calendar files plus events examined), [`MAX_FILE_BYTES`]
//! (one calendar file; a larger one counts as busy for the whole range) and [`MAX_PERIODS`] (busy periods in the answer, after
//! overlapping ones are merged).

use crate::webdav::work::{self, Refused};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use super::caldav::{Period, vevents};
use super::series::{self, Context, Object};
use super::tz::{self, Blocks, Resolver, Stop, Zone};

/// The widest range, in seconds, one free-busy request may cover (400 days).
pub const MAX_WINDOW_SECS: i64 = 400 * 86_400;

/// The most calendar files plus events one free-busy request examines.
pub const MAX_ITEMS: usize = 50_000;

/// The largest calendar file, in bytes, a free-busy request reads; a larger
/// one counts as busy for the whole range.
pub const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// The most busy periods one free-busy answer holds once overlapping periods
/// are merged.
pub const MAX_PERIODS: usize = 10_000;

/// Why a free-busy request was not answered.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum BusyError {
	/// The request asks for more work than one request may take.
	TooMuchWork,
	/// An event repeats by a rule this server cannot evaluate, so the answer
	/// would read as free time that may be busy.
	Unsupported,
	/// A calendar could not be read; the answer would omit its events.
	Unreadable,
	/// The server had no place to run the scan in time.
	Full,
}

impl From<Refused> for BusyError {
	fn from(refused: Refused) -> Self {
		match refused {
			Refused::Busy => Self::Full,
			Refused::Failed => Self::Unreadable,
		}
	}
}

/// The bounds one scan runs under. Production uses [`Limits::standard`]; the
/// tests shrink them so abuse cases stay small.
#[derive(Clone, Copy)]
pub(super) struct Limits {
	pub(super) window_secs: i64,
	pub(super) items: usize,
	pub(super) file_bytes: u64,
	pub(super) periods: usize,
	/// Called on the thread that scans a file; the tests use it to see where
	/// the scan runs.
	pub(super) observe: Option<fn()>,
}

impl Limits {
	pub(super) const fn standard() -> Self {
		Self {
			window_secs: MAX_WINDOW_SECS,
			items: MAX_ITEMS,
			file_bytes: MAX_FILE_BYTES,
			periods: MAX_PERIODS,
			observe: None,
		}
	}
}

/// The busy and the tentative periods of a range.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Answer {
	pub(super) busy: Vec<Period>,
	pub(super) tentative: Vec<Period>,
}

/// What a scan has gathered so far.
#[derive(Default)]
pub(super) struct Scan {
	periods: Vec<Period>,
	/// The periods of events with `STATUS:TENTATIVE`.
	tentative: Vec<Period>,
	/// The zone of floating times in the calendar being scanned.
	floating: Arc<Zone>,
	/// Calendar files plus events examined.
	items: usize,
	/// Periods handed to merges, to show the merging is amortised.
	#[cfg_attr(not(test), allow(dead_code))]
	merged: u64,
	/// Set when the request is gone: the scan stops at its next event.
	cancel: Arc<AtomicBool>,
}

/// Sets the flag when dropped, so the scan of a request that was abandoned
/// (or has finished) does not run on.
struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
	fn drop(&mut self) {
		self.0.store(true, Ordering::Relaxed);
	}
}

/// Scan every `.ics` in each calendar in `calendars`, expand each `VEVENT`
/// over `[start, end)`, and return the busy and tentative periods (clamped to
/// the window). An occurrence that starts before the window and runs into it
/// counts. Floating times are read in the zone of the calendar, else of the
/// account at `account_root`, else of the server.
/// A calendar file larger than the size bound is not read: it is counted as
/// busy for the whole window, the safe answer for something unknown.
/// Children that are themselves symlinks are skipped, they may have been
/// planted in the user's tree, and following them would read events that
/// belong to no account. A directory or file that cannot be read fails the
/// request rather than reading as free.
pub(super) async fn busy_periods(
	calendars: &[PathBuf],
	account_root: &Path,
	start: i64,
	end: i64,
) -> Result<Answer, BusyError> {
	free_busy_within(calendars, account_root, start, end, Limits::standard()).await
}

/// Every period, busy or tentative, under the bounds of a test.
#[cfg(test)]
pub(super) async fn busy_periods_within(
	calendars: &[PathBuf],
	start: i64,
	end: i64,
	limits: Limits,
) -> Result<Vec<Period>, BusyError> {
	let root = calendars.first().cloned().unwrap_or_default();
	let answer = free_busy_within(calendars, &root, start, end, limits).await?;
	let mut periods = [answer.busy, answer.tentative].concat();
	periods.sort_unstable();
	Ok(periods)
}

fn missing(error: &std::io::Error) -> bool {
	error.kind() == std::io::ErrorKind::NotFound
}

pub(super) async fn free_busy_within(
	calendars: &[PathBuf],
	account_root: &Path,
	start: i64,
	end: i64,
	limits: Limits,
) -> Result<Answer, BusyError> {
	if end.saturating_sub(start) > limits.window_secs {
		return Err(BusyError::TooMuchWork);
	}
	let mut scan = Scan::default();
	let _cancel = CancelOnDrop(Arc::clone(&scan.cancel));
	for calendar in calendars {
		let mut dir = match tokio::fs::read_dir(calendar).await {
			Ok(dir) => dir,
			Err(error) if missing(&error) => continue,
			Err(_) => return Err(BusyError::Unreadable),
		};
		scan.floating =
			tz::floating_off_workers(calendar.clone(), account_root.to_path_buf(), start, end)
				.await?;
		loop {
			let child = match dir.next_entry().await {
				Ok(Some(child)) => child,
				Ok(None) => break,
				Err(_) => return Err(BusyError::Unreadable),
			};
			let kind = match child.file_type().await {
				Ok(kind) => kind,
				Err(error) if missing(&error) => continue,
				Err(_) => return Err(BusyError::Unreadable),
			};
			if !crate::util::fs_walk::allowed(&child.path(), kind) {
				continue;
			}
			let name = child.file_name();
			if !super::caldav::is_ics_path(&name.to_string_lossy()) {
				continue;
			}
			if let Ok(sym) = std::fs::symlink_metadata(child.path())
				&& sym.file_type().is_symlink()
			{
				continue;
			}
			scan.items += 1;
			if scan.items > limits.items {
				return Err(BusyError::TooMuchWork);
			}
			let length = match child.metadata().await {
				Ok(meta) => meta.len(),
				Err(error) if missing(&error) => continue,
				Err(_) => return Err(BusyError::Unreadable),
			};
			if length > limits.file_bytes {
				scan.periods.push((start, end));
				continue;
			}
			let data = match tokio::fs::read(child.path()).await {
				Ok(data) => data,
				Err(error) if missing(&error) => continue,
				Err(_) => return Err(BusyError::Unreadable),
			};
			// Parsing and expanding are CPU work: keep them off the async workers.
			let (back, outcome) = work::blocking(move || {
				let mut scan = scan;
				let text = String::from_utf8_lossy(&data);
				let outcome = collect_busy(&text, start, end, &mut scan, limits);
				(scan, outcome)
			})
			.await?;
			scan = back;
			outcome?;
		}
	}
	scan.periods.sort_unstable();
	scan.tentative.sort_unstable();
	if scan.held() > limits.periods {
		scan.merge();
		if scan.held() > limits.periods {
			return Err(BusyError::TooMuchWork);
		}
	}
	let answer = Answer {
		busy: scan.periods,
		tentative: scan.tentative,
	};
	Ok(answer)
}

impl Scan {
	fn held(&self) -> usize {
		self.periods.len() + self.tentative.len()
	}

	fn merge(&mut self) {
		merge_overlapping(&mut self.periods);
		merge_overlapping(&mut self.tentative);
	}
}

/// Parse the `VEVENT`s in one iCalendar object and add the busy periods their
/// occurrences produce within `[start, end)` to `scan`. The periods are
/// merged only once they pass twice the bound, and the request fails if the
/// merged ones still pass the bound itself, so each merge is paid for by at
/// least as many new periods as it holds. Every event, occurrence, exception,
/// override and time zone step counts against the item bound.
///
/// Cancelled and transparent occurrences take no time. An event whose
/// repetition, or whose `VTIMEZONE`, this server does not evaluate is refused,
/// unless it cannot reach the range (it starts after it, or its `UNTIL` is
/// before it): then it is not looked at, so a finished series never spoils a
/// calendar.
pub(super) fn collect_busy(
	ics: &str,
	start: i64,
	end: i64,
	scan: &mut Scan,
	limits: Limits,
) -> Result<(), BusyError> {
	if let Some(observe) = limits.observe {
		observe();
	}
	// Zones are resolved afresh for each object: a resolver keeps the text of
	// every definition it built, which over a whole calendar has no bound.
	let mut resolver = Resolver::default();
	resolver.cover(start, end);
	let object = Object::new(vevents(ics));
	let mut blocks = Blocks::read(ics);
	for index in 0..object.len() {
		if scan.cancel.load(Ordering::Relaxed) {
			return Err(BusyError::Unreadable);
		}
		scan.items += 1;
		if scan.items > limits.items {
			return Err(BusyError::TooMuchWork);
		}
		let mut left = limits.items.saturating_sub(scan.items);
		let mut context = Context {
			resolver: &mut resolver,
			blocks: &mut blocks,
			floating: &scan.floating,
			cancel: Some(&scan.cancel),
		};
		let found = series::instances(&object, index, (start, end), true, &mut context, &mut left)
			.map_err(|stop| match stop {
				Stop::TooMuchWork => BusyError::TooMuchWork,
				Stop::Unsupported => BusyError::Unsupported,
			})?;
		scan.items = scan.items.saturating_add(found.charged);
		if found.exceeded || scan.items > limits.items {
			return Err(BusyError::TooMuchWork);
		}
		for instance in found.instances {
			let member = object.member(instance.member);
			let busy_end = instance.end.min(end);
			let busy_start = instance.start.max(start);
			if member.takes_time() && busy_end > busy_start {
				if member.tentative {
					scan.tentative.push((busy_start, busy_end));
				} else {
					scan.periods.push((busy_start, busy_end));
				}
			}
		}
		if scan.held() > limits.periods.saturating_mul(2) {
			scan.merged += scan.held() as u64;
			scan.merge();
			if scan.held() > limits.periods {
				return Err(BusyError::TooMuchWork);
			}
		}
	}
	Ok(())
}

/// Sort `periods` and merge the ones that overlap or touch.
fn merge_overlapping(periods: &mut Vec<Period>) {
	periods.sort_unstable();
	let mut merged: Vec<Period> = Vec::with_capacity(periods.len());
	for &(start, end) in periods.iter() {
		match merged.last_mut() {
			Some(last) if start <= last.1 => last.1 = last.1.max(end),
			_ => merged.push((start, end)),
		}
	}
	*periods = merged;
}

#[cfg(test)]
mod tests;
