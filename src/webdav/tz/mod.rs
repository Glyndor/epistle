//! Time zones: what a `TZID`, a floating time or a date means as instants.
//!
//! A `TZID` is looked up in the zone database of the host (the TZif files
//! under [`SYSTEM_ZONES`]), then in the `VTIMEZONE` of the object that names
//! it, then in the table of names some desktop clients write. A time whose zone
//! none of these gives is not read as UTC: it covers every instant any offset
//! could make of it.

use crate::util::fs_walk::rooted;
use crate::webdav::work::{self, Refused};
use std::collections::{BTreeSet, HashMap};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

mod posix;
#[cfg(test)]
pub(in crate::webdav) mod retained;
mod tzif;
mod vtimezone;
mod windows;

pub(crate) use vtimezone::Blocks;

/// Where the host keeps its zone database. The data, and so its version,
/// comes with the host's or the container image's `tzdata` package.
pub(crate) const SYSTEM_ZONES: &str = "/usr/share/zoneinfo";

/// The file that holds the time zone of a calendar, or of an account at the
/// root of its tree: the `calendar-timezone` iCalendar object (RFC 4791
/// §5.2.2).
pub(crate) const TIMEZONE_FILE: &str = ".calendar-timezone";

const DAY: i64 = 86_400;

/// The offsets an unknown zone may have: up to 14 hours east of UTC and up to
/// 12 hours west of it.
const EAST_MOST: i64 = 14 * 3600;
const WEST_MOST: i64 = 12 * 3600;

/// The span a `VTIMEZONE` is expanded over when a range has an open end.
const HORIZON: i64 = 100 * 366 * DAY;

/// The largest zone or calendar time zone file read.
const MAX_ZONE_FILE: u64 = 256 * 1024;

/// The steps the `VTIMEZONE` of a calendar's own time zone may take.
const FLOATING_WORK: usize = 50_000;

/// The most distinct unknown identifiers the log names.
const MAX_REPORTED: usize = 64;

static DEFAULT_ZONE: RwLock<String> = RwLock::new(String::new());
static REPORTED: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

/// Why a zone could not be worked out within what a request may spend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stop {
	/// The work ran out.
	TooMuchWork,
	/// A `VTIMEZONE` repeats by a rule that is not evaluated.
	Unsupported,
}

/// The offsets of one zone over time.
#[derive(Debug, Default)]
pub(crate) enum Zone {
	/// UTC.
	#[default]
	Utc,
	/// A zone with known offsets.
	Offsets(Offsets),
	/// A zone nothing describes.
	Unknown,
}

/// The changes of offset of a zone.
#[derive(Debug)]
pub(crate) struct Offsets {
	/// The offset before the first change.
	initial: i64,
	/// `(instant, offset from then on)`, in order.
	transitions: Vec<(i64, i64)>,
	/// The yearly rule that holds from the last change on.
	tail: Option<posix::Posix>,
}

impl Zone {
	/// The offset east of UTC at the instant `at`.
	fn offset_at(&self, at: i64) -> i64 {
		let Zone::Offsets(offsets) = self else {
			return 0;
		};
		if let Some(tail) = &offsets.tail
			&& offsets.transitions.last().is_none_or(|last| at >= last.0)
		{
			return tail.offset_at(at);
		}
		let index = offsets.transitions.partition_point(|change| change.0 <= at);
		match index.checked_sub(1) {
			Some(last) => offsets.transitions[last].1,
			None => offsets.initial,
		}
	}

	/// The earliest and latest instant the wall-clock time `local` may name.
	/// The two are the same for a known zone: a time that does not exist moves
	/// forward by the change, and one that happens twice is the first.
	pub(crate) fn to_utc(&self, local: i64) -> (i64, i64) {
		match self {
			Zone::Utc => (local, local),
			Zone::Unknown => (
				local.saturating_sub(EAST_MOST),
				local.saturating_add(WEST_MOST),
			),
			Zone::Offsets(_) => {
				let before = self.offset_at(local.saturating_sub(DAY));
				let after = self.offset_at(local.saturating_add(DAY));
				let first = local.saturating_sub(before);
				let second = local.saturating_sub(after);
				let at = match (
					self.offset_at(first) == before,
					self.offset_at(second) == after,
				) {
					(true, true) => first.min(second),
					(false, true) => second,
					_ => first,
				};
				(at, at)
			}
		}
	}

	/// The wall-clock time at the instant `at`, the latest one it may be.
	pub(crate) fn to_local(&self, at: i64) -> i64 {
		match self {
			Zone::Unknown => at.saturating_add(EAST_MOST),
			_ => at.saturating_add(self.offset_at(at)),
		}
	}

	/// How far a wall-clock time may lie from its instant.
	pub(crate) fn margin(&self) -> i64 {
		match self {
			Zone::Utc => 0,
			_ => DAY,
		}
	}
}

/// Resolves identifiers for one request, keeping what it has read.
#[derive(Debug)]
pub(crate) struct Resolver {
	database: PathBuf,
	span: (i64, i64),
	named: HashMap<String, Option<Arc<Zone>>>,
}

impl Default for Resolver {
	fn default() -> Self {
		Self {
			database: PathBuf::from(SYSTEM_ZONES),
			span: (0, HORIZON),
			named: HashMap::new(),
		}
	}
}

impl Resolver {
	/// Set the range the request asks about, which bounds how far a
	/// `VTIMEZONE` is expanded.
	pub(crate) fn cover(&mut self, start: i64, end: i64) {
		let from = match (start, end) {
			(i64::MIN, i64::MAX) => 0,
			(i64::MIN, end) => end.saturating_sub(HORIZON),
			(start, _) => start,
		};
		let to = if end == i64::MAX {
			from.saturating_add(HORIZON)
		} else {
			end
		};
		self.span = (from, to);
	}

	/// The zone `tzid` names in an object with the zones `blocks`. Reading and
	/// expanding a `VTIMEZONE` is paid for from `left`, once per identifier,
	/// object and range, whether it succeeds or not. A definition the work
	/// does not cover leaves none.
	pub(crate) fn zone(
		&mut self,
		tzid: &str,
		blocks: &mut Blocks,
		left: &mut usize,
	) -> Result<Arc<Zone>, Stop> {
		let tzid = tzid.trim();
		let key = (self.span, tzid.to_string());
		let zone = match blocks.resolved.get(&key) {
			Some(known) => known.clone(),
			None => {
				let zone = self.resolve(tzid, blocks, left);
				blocks.resolved.insert(key, zone.clone());
				zone
			}
		};
		if matches!(zone, Err(Stop::TooMuchWork)) {
			*left = 0;
		}
		zone
	}

	fn resolve(
		&mut self,
		tzid: &str,
		blocks: &Blocks,
		left: &mut usize,
	) -> Result<Arc<Zone>, Stop> {
		if is_utc(tzid) {
			return Ok(Arc::new(Zone::Utc));
		}
		if let Some(zone) = self.named(tzid) {
			return Ok(zone);
		}
		// Some clients prefix the name: `/vendor/version/America/New_York`.
		if tzid.starts_with('/') {
			let parts: Vec<&str> = tzid.split('/').collect();
			for count in [3, 2] {
				let tail = parts[parts.len().saturating_sub(count)..].join("/");
				if let Some(zone) = self.named(&tail) {
					return Ok(zone);
				}
			}
		}
		if let Some(block) = blocks.get(tzid)
			&& let Some(offsets) = vtimezone::build(block, self.span, left)?
		{
			return Ok(Arc::new(Zone::Offsets(offsets)));
		}
		if let Some(zone) = windows::iana(tzid).and_then(|name| self.named(name)) {
			return Ok(zone);
		}
		report_unknown(tzid);
		Ok(Arc::new(Zone::Unknown))
	}

	fn named(&mut self, name: &str) -> Option<Arc<Zone>> {
		if let Some(known) = self.named.get(name) {
			return known.clone();
		}
		let zone = load(&self.database, name).map(Arc::new);
		self.named.insert(name.to_string(), zone.clone());
		zone
	}
}

fn is_utc(name: &str) -> bool {
	["UTC", "Etc/UTC", "GMT", "Etc/GMT", "Z"]
		.iter()
		.any(|utc| name.eq_ignore_ascii_case(utc))
}

/// Whether `name` may be a path under the database: identifiers come from
/// clients, so none may leave it.
fn is_zone_name(name: &str) -> bool {
	!name.is_empty()
		&& name.len() <= 64
		&& name.split('/').all(|part| {
			!part.is_empty()
				&& !part.starts_with('.')
				&& part
					.bytes()
					.all(|b| b.is_ascii_alphanumeric() || b"_+-.".contains(&b))
		})
}

fn load(database: &Path, name: &str) -> Option<Zone> {
	if !is_zone_name(name) {
		return None;
	}
	let path = database.join(name);
	let metadata = std::fs::metadata(&path).ok()?;
	if !metadata.is_file() || metadata.len() > MAX_ZONE_FILE {
		return None;
	}
	tzif::parse(&std::fs::read(path).ok()?).map(Zone::Offsets)
}

fn report_unknown(tzid: &str) {
	let shown: String = tzid.chars().take(64).collect();
	// The lock is let go before the warning: a log consumer that has stopped
	// must not stop every request that meets an unknown zone.
	let report = {
		let mut seen = REPORTED.lock().unwrap_or_else(PoisonError::into_inner);
		seen.len() < MAX_REPORTED && seen.insert(shown.clone())
	};
	if report {
		tracing::warn!(
			tzid = ?shown,
			"unknown time zone: its events count as busy at every offset it could have"
		);
	}
}

/// Whether the configuration may name `name` as a zone. A host without a zone
/// database takes any well-formed name.
pub(crate) fn is_known(name: &str) -> bool {
	let database = Path::new(SYSTEM_ZONES);
	is_utc(name)
		|| if database.is_dir() {
			load(database, name).is_some()
		} else {
			is_zone_name(name)
		}
}

/// Set the zone of floating times for calendars that name none
/// (`[calendar] default_timezone`).
pub(crate) fn set_default_timezone(name: &str) {
	*DEFAULT_ZONE.write().unwrap_or_else(PoisonError::into_inner) = name.to_string();
}

/// The zone floating times and dates of `calendar` are read in: the
/// calendar's own, else the account's, else the server's.
pub(crate) fn floating(calendar: &Path, account_root: &Path, start: i64, end: i64) -> Arc<Zone> {
	let default = DEFAULT_ZONE
		.read()
		.unwrap_or_else(PoisonError::into_inner)
		.clone();
	floating_or(calendar, account_root, &default, (start, end))
}

/// [`floating`] on the blocking pool.
pub(in crate::webdav) async fn floating_off_workers(
	calendar: PathBuf,
	account_root: PathBuf,
	start: i64,
	end: i64,
) -> Result<Arc<Zone>, Refused> {
	match work::blocking(move || floating(&calendar, &account_root, start, end)).await {
		Err(Refused::Failed) => Ok(Arc::new(Zone::Unknown)),
		answer => answer,
	}
}

fn floating_or(calendar: &Path, account_root: &Path, default: &str, span: (i64, i64)) -> Arc<Zone> {
	let mut resolver = Resolver::default();
	resolver.cover(span.0, span.1);
	for dir in [calendar, account_root] {
		if let Some(zone) = stored(&mut resolver, account_root, &dir.join(TIMEZONE_FILE)) {
			return zone;
		}
	}
	if default.is_empty() {
		return Arc::new(Zone::Utc);
	}
	resolver
		.zone(default, &mut Blocks::default(), &mut 0)
		.unwrap_or_else(|_| Arc::new(Zone::Unknown))
}

/// What the time zone file at `path`, under `root`, says: `None` when there is
/// no file there to read (none, a link, a special file, one too large), and
/// [`Zone::Unknown`] when what it holds cannot be understood.
///
/// The file is opened once and read from that handle, so what was checked is
/// what is read.
fn stored(resolver: &mut Resolver, root: &Path, path: &Path) -> Option<Arc<Zone>> {
	let file = rooted::open(root, path).ok()?;
	if file.metadata().ok()?.len() > MAX_ZONE_FILE {
		return None;
	}
	let mut bytes = Vec::new();
	if file
		.take(MAX_ZONE_FILE + 1)
		.read_to_end(&mut bytes)
		.is_err()
	{
		return Some(Arc::new(Zone::Unknown));
	}
	// The file may have grown since its length was read.
	if bytes.len() as u64 > MAX_ZONE_FILE {
		return None;
	}
	Some(understood(resolver, &bytes).unwrap_or_else(|| Arc::new(Zone::Unknown)))
}

/// The zone of the first `VTIMEZONE` of `bytes`.
fn understood(resolver: &mut Resolver, bytes: &[u8]) -> Option<Arc<Zone>> {
	let mut blocks = Blocks::read(std::str::from_utf8(bytes).ok()?);
	let first = blocks.first()?.to_string();
	resolver
		.zone(&first, &mut blocks, &mut { FLOATING_WORK })
		.ok()
}

#[cfg(test)]
mod tests;
