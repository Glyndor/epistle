//! The audit log on disk: one JSON object per line in
//! `<data_dir>/audit/<YYYY-MM-DD>.jsonl`, the day being the UTC one.
//!
//! The functions that write the `epistle::api::audit` log lines call [`keep`]
//! with the same values, so a line and its stored event say the same thing.
//! Nothing is written unless `[audit] keep_days` is above zero and the
//! process [`install`]ed the log.
//!
//! The folder is `0700` and each file `0600`. An event goes out in one
//! `O_APPEND` write followed by `sync_data`, so two processes can write the
//! same file, and a writer holds `.audit.lock` for the write, waiting at most
//! [`LOCK_WAIT`](crate::storage::lock::LOCK_WAIT) for it. The line is
//! written before the change it records is answered, off the async worker. A
//! write that fails is logged at most once a minute and never fails the change
//! the event is about.

use std::io::{self, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Map, Value};

use super::delivery_log::{day_name, now_epoch, parse_rfc3339};
use crate::storage::lock::lock_open;
use crate::util::blocking::may_block;
use crate::util::fs_walk::rooted_write;

mod read;
pub(crate) use read::{Invalid, Request, Selection, domains as event_domains, end, page};

/// The folder of the log under the data directory.
const FOLDER: &str = "audit";

/// The most bytes one stored line takes, its newline included.
const MAX_LINE: usize = 4096;

/// What ends a value that was cut to fit in a line.
const CUT: &str = "[cut]";

/// A string this short is never cut: the pseudonym of an account and the name
/// of an event are.
const SHORTEST_CUT: usize = 64;

/// Seconds between two warnings about a log that cannot be written.
const WARN_EVERY_SECS: u64 = 60;

/// The audit log of one data directory.
#[derive(Debug, Clone)]
pub(crate) struct AuditLog {
	data_dir: PathBuf,
}

/// The log of this process, once [`install`] found one to keep.
static PROCESS: OnceLock<AuditLog> = OnceLock::new();

/// When the last warning about a failed write was logged.
static WARNED_AT: AtomicU64 = AtomicU64::new(0);

#[cfg(test)]
thread_local! {
	/// The log a test keeps the events of its own thread in.
	static SCOPED: std::cell::RefCell<Option<AuditLog>> = const { std::cell::RefCell::new(None) };
}

/// Puts the log of the test thread back when it is dropped.
#[cfg(test)]
pub(crate) struct Scoped(Option<AuditLog>);

#[cfg(test)]
impl Drop for Scoped {
	fn drop(&mut self) {
		SCOPED.with(|slot| *slot.borrow_mut() = self.0.take());
	}
}

/// Keep the events this thread writes in `log` while the guard lives.
#[cfg(test)]
pub(crate) fn scoped(log: Option<AuditLog>) -> Scoped {
	Scoped(SCOPED.with(|slot| slot.replace(log)))
}

/// The log set by [`scoped`] on this thread.
#[cfg(test)]
pub(crate) fn scoped_log() -> Option<AuditLog> {
	SCOPED.with(|slot| slot.borrow().clone())
}

/// Whether this process keeps audit lines, which [`install`] decides.
pub(crate) fn installed() -> bool {
	PROCESS.get().is_some()
}

/// Keep the events of this process under `data_dir` when `keep_days` asks for
/// it. Called once at startup; a second call keeps the first directory.
pub(crate) fn install(data_dir: &Path, keep_days: u32) {
	if keep_days > 0 {
		let _ = PROCESS.set(AuditLog::new(data_dir));
	}
}

fn current() -> Option<AuditLog> {
	#[cfg(test)]
	if let Some(log) = scoped_log() {
		return Some(log);
	}
	PROCESS.get().cloned()
}

/// Store the event `event` with its `fields`, when the log is kept.
///
/// The line is written and synced before this returns, so the change the
/// event records is answered only after its line is on disk. The write waits
/// for the lock of the log off the async worker.
pub(crate) fn keep(event: &str, fields: &[(&str, Value)]) {
	let Some(log) = current() else {
		return;
	};
	let now = now_epoch();
	may_block(|| write_now(&log, now, event, fields));
}

/// Write the event now, warning at most once a minute when it fails.
fn write_now(log: &AuditLog, now: u64, event: &str, fields: &[(&str, Value)]) {
	if let Err(error) = log.append(now, event, fields)
		&& warning_due(&WARNED_AT, now)
	{
		tracing::warn!(%error, "the audit log cannot be written");
	}
}

/// The lock that serialises the writes of the log under `data_dir`.
fn lock_path(data_dir: &Path) -> PathBuf {
	data_dir.join(".audit.lock")
}

/// Whether a warning is due at `now`, taking note of it when it is.
fn warning_due(last: &AtomicU64, now: u64) -> bool {
	let before = last.load(Ordering::Relaxed);
	now.saturating_sub(before) >= WARN_EVERY_SECS
		&& last
			.compare_exchange(before, now, Ordering::Relaxed, Ordering::Relaxed)
			.is_ok()
}

impl AuditLog {
	/// The log under `data_dir`. The folder is made by the first event.
	pub(crate) fn new(data_dir: &Path) -> Self {
		Self {
			data_dir: data_dir.to_path_buf(),
		}
	}

	/// Append the event that happened at `now`, in epoch seconds, to the file
	/// of its day.
	pub(crate) fn append(&self, now: u64, event: &str, fields: &[(&str, Value)]) -> io::Result<()> {
		let mut record = Map::new();
		record.insert("time".to_string(), now.into());
		record.insert("event".to_string(), event.into());
		for (name, value) in fields {
			record.insert((*name).to_string(), value.clone());
		}
		let mut line = encode(record)?;
		let folder = self.data_dir.join(FOLDER);
		// The data directory is created before the lock, which lives in it.
		super::create_private_dir(&self.data_dir, &folder)?;
		let path = lock_path(&self.data_dir);
		let lock = rooted_write::open_lock(&self.data_dir, &path)?;
		lock_open(&lock, &path, false)?;
		let file = folder.join(file_name(now / 86_400));
		let mut file = rooted_write::open_append_read(&self.data_dir, &file, 0o600)?;
		// A line that a crash left unfinished is ended first, so that it does
		// not take this event with it.
		let length = file.metadata()?.len();
		if length > 0 {
			let mut last = [0u8; 1];
			file.read_exact_at(&mut last, length - 1)?;
			if last[0] != b'\n' {
				line.insert(0, b'\n');
			}
		}
		file.write_all(&line)?;
		file.sync_data()
	}
}

/// `record` as one line: its longest strings are cut until it fits, then its
/// longest lists, so that no event is left out for its size.
fn encode(mut record: Map<String, Value>) -> io::Result<Vec<u8>> {
	loop {
		let mut line = serde_json::to_vec(&record).map_err(io::Error::other)?;
		if line.len() < MAX_LINE {
			line.push(b'\n');
			return Ok(line);
		}
		let longest = record
			.iter()
			.filter_map(|(name, value)| value.as_str().map(|text| (text.len(), name.clone())))
			.max();
		if let Some((length, name)) = longest.filter(|(length, _)| *length > SHORTEST_CUT) {
			if let Some(Value::String(text)) = record.get_mut(&name) {
				let mut end = length / 2;
				while !text.is_char_boundary(end) {
					end -= 1;
				}
				text.truncate(end);
				text.push_str(CUT);
			}
		} else {
			cut_longest_list(&mut record)?;
		}
	}
}

/// Cut the longest list of `record` that is not cut yet to the whole entries
/// that fit in a line, [`CUT`] after them.
fn cut_longest_list(record: &mut Map<String, Value>) -> io::Result<()> {
	let longest = record
		.iter()
		.filter(|(_, value)| {
			value
				.as_array()
				.is_some_and(|list| list.last().is_some_and(|last| last != CUT))
		})
		.map(|(name, value)| (value.to_string().len(), name.clone()))
		.max();
	let Some((_, name)) = longest else {
		return Err(io::Error::other("the audit event does not fit in a line"));
	};
	let entries = match record.insert(name.clone(), Value::Array(vec![CUT.into()])) {
		Some(Value::Array(entries)) => entries,
		_ => Vec::new(),
	};
	// The bytes of the line with the marker alone, and its newline.
	let used = serde_json::to_vec(record).map_err(io::Error::other)?.len() + 1;
	let mut room = MAX_LINE.saturating_sub(used);
	let kept = entries.into_iter().take_while(|entry| {
		// An entry takes its own bytes and a comma.
		let size = entry.to_string().len() + 1;
		let fits = size <= room;
		room = room.saturating_sub(size);
		fits
	});
	if let Some(Value::Array(list)) = record.get_mut(&name) {
		list.splice(0..0, kept);
	}
	Ok(())
}

/// The file name of the UTC day `day` days after 1970-01-01.
fn file_name(day: u64) -> String {
	format!("{}.jsonl", day_name(i64::try_from(day).unwrap_or_default()))
}

/// The day `YYYY-MM-DD` names, in days after 1970-01-01, or `None` when it
/// is not a day of the calendar written that way.
pub(crate) fn day_number(text: &str) -> Option<u64> {
	let day = parse_rfc3339(&format!("{text}T00:00:00Z")).ok()? / 86_400;
	(day_name(i64::try_from(day).ok()?) == text).then_some(day)
}

/// Remove the files of the days more than `keep_days` before the day of `now`,
/// every one when `keep_days` is zero. Files that are not named as a day are
/// left alone. Returns how many were removed.
pub(crate) fn prune(data_dir: &Path, keep_days: u32, now: u64) -> io::Result<u64> {
	let folder = data_dir.join(FOLDER);
	let entries = match std::fs::read_dir(&folder) {
		Ok(entries) => entries,
		Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(0),
		Err(error) => return Err(error),
	};
	let today = now / 86_400;
	let mut removed = 0;
	for entry in entries {
		let entry = entry?;
		let name = entry.file_name();
		let Some(day) = name
			.to_str()
			.and_then(|name| name.strip_suffix(".jsonl"))
			.and_then(day_number)
		else {
			continue;
		};
		if keep_days == 0 || today.saturating_sub(day) > u64::from(keep_days) {
			std::fs::remove_file(entry.path())?;
			removed += 1;
		}
	}
	if keep_days == 0 {
		// Only an empty folder goes; what else is in it stays.
		let _ = std::fs::remove_dir(&folder);
	}
	Ok(removed)
}

#[cfg(test)]
mod tests;
