//! Reading the delivery log newest record first, a page at a time.
//!
//! The day files are taken newest first and each one from its end, so the
//! latest records come first without a day being held in memory. A page
//! that does not reach the end of the log says where it stopped, as a day
//! file and how many of its bytes are still to be read. Records appended
//! later lie past that point, and a day file that has been swept since is
//! not there to be read.

use std::fs;

use super::lines::{Line, MAX_LINE_BYTES, day_in_window};
use super::read::Stored;
use super::{DeliveryLog, DeliveryRecord, date_for_epoch};
use crate::directory_store::AccountId;

mod backwards;
use backwards::Backwards;

/// Where a page stopped: a day file and how much of it is left to read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogPosition {
	/// The name of the day file.
	pub file: String,
	/// The bytes at the start of that file that have not been read.
	pub offset: u64,
}

/// The most one page reads before it is returned as it stands.
#[derive(Debug, Clone, Copy)]
pub struct ReadBound {
	/// Lines read, whether they match or not.
	pub lines: u64,
	/// Bytes read. The line that crosses the bound is still read whole.
	pub bytes: u64,
}

impl ReadBound {
	/// What one API request reads.
	pub const PER_REQUEST: Self = Self {
		lines: 50_000,
		bytes: 16 * 1024 * 1024,
	};

	/// No bound: a command run by the operator reads what it was asked for.
	const NONE: Self = Self {
		lines: u64::MAX,
		bytes: u64::MAX,
	};
}

/// A page of the log.
#[derive(Debug)]
pub struct LogPage {
	/// The records that passed the filter, newest first.
	pub records: Vec<DeliveryRecord>,
	/// Where the next page starts; `None` when there is nothing left.
	pub next: Option<LogPosition>,
}

impl DeliveryLog {
	/// Up to `limit` records that pass `filter`, newest first, starting at
	/// `from` or at the newest one. A day file outside `window` (epoch
	/// seconds, either end open) is not opened; `filter` decides on the
	/// exact second, and sees the identifier the line kept for its account.
	/// The page is short, with a position to go on from, when `bound` is
	/// reached first.
	pub fn page<F>(
		&self,
		limit: usize,
		window: (Option<u64>, Option<u64>),
		from: Option<&LogPosition>,
		bound: ReadBound,
		filter: F,
	) -> std::io::Result<LogPage>
	where
		F: FnMut(&DeliveryRecord, Option<AccountId>) -> bool,
	{
		self.walk(limit, window, from, bound, true, filter)
	}

	/// The newest `limit` records that pass `filter`, newest first, with no
	/// bound on what is read to find them.
	pub fn newest<F>(
		&self,
		limit: usize,
		window: (Option<u64>, Option<u64>),
		mut filter: F,
	) -> std::io::Result<Vec<DeliveryRecord>>
	where
		F: FnMut(&DeliveryRecord) -> bool,
	{
		let page = self.walk(limit, window, None, ReadBound::NONE, false, |record, _| {
			filter(record)
		})?;
		Ok(page.records)
	}

	/// The walk behind [`DeliveryLog::page`]. With `look_ahead` it goes on
	/// past a full page to the next record that passes, so that a page with
	/// nothing after it carries no position; without, it stops when full.
	fn walk<F>(
		&self,
		limit: usize,
		(since, until): (Option<u64>, Option<u64>),
		from: Option<&LogPosition>,
		bound: ReadBound,
		look_ahead: bool,
		mut filter: F,
	) -> std::io::Result<LogPage>
	where
		F: FnMut(&DeliveryRecord, Option<AccountId>) -> bool,
	{
		let mut page = LogPage {
			records: Vec::new(),
			next: None,
		};
		if !self.root.is_dir() {
			return Ok(page);
		}
		let first = since.map(|epoch| date_for_epoch(epoch).to_string());
		let last = until.map(|epoch| date_for_epoch(epoch).to_string());
		let mut names: Vec<String> = Vec::new();
		for entry in fs::read_dir(&self.root)? {
			let Ok(name) = entry?.file_name().into_string() else {
				continue;
			};
			if name.ends_with(".jsonl")
				&& day_in_window(&name, first.as_deref(), last.as_deref())
				&& from.is_none_or(|at| name <= at.file)
			{
				names.push(name);
			}
		}
		names.sort_unstable();
		names.reverse();
		let (mut lines, mut bytes) = (0u64, 0u64);
		let mut line = Vec::new();
		for name in names {
			let end = from.filter(|at| at.file == name).map(|at| at.offset);
			let mut reader = match fs::File::open(self.root.join(&name))
				.and_then(|file| Backwards::new(file, end))
			{
				Ok(reader) => reader,
				Err(error) => {
					tracing::warn!(file = %name, %error, "delivery log file could not be read");
					continue;
				}
			};
			loop {
				let before = reader.position();
				if before == 0 {
					break;
				}
				if lines >= bound.lines || bytes >= bound.bytes {
					page.next = Some(LogPosition {
						file: name,
						offset: before,
					});
					return Ok(page);
				}
				let read = match reader.previous(&mut line, MAX_LINE_BYTES) {
					Ok(Line::End) => break,
					Ok(read) => read,
					Err(error) => {
						tracing::warn!(file = %name, %error, "delivery log file could not be read");
						break;
					}
				};
				lines += 1;
				bytes = bytes.saturating_add(before - reader.position());
				if read == Line::TooLong {
					tracing::warn!(file = %name, "delivery log line over the size limit skipped");
					continue;
				}
				if line.is_empty() {
					continue;
				}
				let stored: Stored = match serde_json::from_slice(&line) {
					Ok(stored) => stored,
					Err(error) => {
						tracing::warn!(file = %name, place = ?crate::storage::unparsable::json_place(&error), "delivery log line did not parse");
						continue;
					}
				};
				if !filter(&stored.record, stored.account_id) {
					continue;
				}
				if page.records.len() >= limit {
					page.next = Some(LogPosition {
						file: name,
						offset: before,
					});
					return Ok(page);
				}
				page.records.push(stored.record);
				if !look_ahead && page.records.len() >= limit {
					return Ok(page);
				}
			}
		}
		Ok(page)
	}
}

#[cfg(test)]
mod tests;
