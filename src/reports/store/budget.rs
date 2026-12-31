//! The byte caps of the reports received: any server may send them, and they
//! are kept outside every account quota.
//!
//! Each kind of report is counted apart. Room is taken from the day that
//! holds most bytes, its largest file first, so a day of ordinary size stays
//! while a larger one exists. A report larger than the file that would make
//! room for it is the one not stored.
//!
//! The bytes found are remembered, and the files are read again only when a
//! cap would be reached or the day changes.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex, MutexGuard, TryLockError};
use std::time::{Duration, SystemTime};

use crate::util::path_containment::contained;

/// Most bytes one stored report takes, after decompression.
pub(super) const MAX_REPORT_BYTES: usize = 8 * 1024 * 1024;

/// Most bytes one day of one kind of report received takes.
pub(super) const MAX_DAY_BYTES: u64 = 64 * 1024 * 1024;

/// Most bytes the reports received take together; each of the two kinds,
/// DMARC and TLS-RPT, has half.
pub(super) const MAX_STORE_BYTES: u64 = 512 * 1024 * 1024;

/// The limits one kind of report is held to.
#[derive(Clone, Copy)]
pub(super) struct Caps {
	/// Most bytes one day takes.
	pub(super) day: u64,
	/// Most bytes all days take.
	pub(super) kind: u64,
}

/// The limits the server applies.
pub(super) const CAPS: Caps = Caps {
	day: MAX_DAY_BYTES,
	kind: MAX_STORE_BYTES / 2,
};

struct Stored {
	day: OsString,
	written: SystemTime,
	path: PathBuf,
	len: u64,
	/// It could not be removed, so it is no candidate.
	stuck: bool,
}

/// The bytes of one bucket as of the last report stored in it.
pub(super) struct Totals {
	day: OsString,
	today: u64,
	total: u64,
}

/// One at a time: making room for a received report and writing its line are
/// one step, so no count misses a line being written and no file is removed
/// under a writer. Only the server writes received reports, so a lock of the
/// process is enough.
static ROOM: Mutex<BTreeMap<PathBuf, Totals>> = Mutex::new(BTreeMap::new());

/// The room made for one report, kept until its line is written.
pub(super) type Room = MutexGuard<'static, BTreeMap<PathBuf, Totals>>;

/// Longest one report waits for the room and for its file together.
#[cfg(not(test))]
pub(super) const WAIT: Duration = Duration::from_secs(2);
#[cfg(test)]
pub(super) const WAIT: Duration = Duration::from_millis(500);

/// The room, if nobody has it right now.
pub(super) fn try_room() -> Option<Room> {
	match ROOM.try_lock() {
		Ok(room) => Some(room),
		Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner()),
		Err(TryLockError::WouldBlock) => None,
	}
}

/// Make room in `bucket` for a report of `incoming` bytes received on `day`,
/// first within that day and then within the whole bucket. `held` is the file
/// the report goes to, which is emptied where another would be removed.
/// `false` when the report is not to be stored: nothing is removed unless what
/// would go is enough.
pub(super) fn make_room(
	room: &mut Room,
	data_dir: &Path,
	bucket: &str,
	day: &str,
	incoming: u64,
	caps: Caps,
	held: Option<(&Path, &File)>,
) -> bool {
	let root = data_dir.join("reports").join(bucket);
	if let Some(seen) = room.get_mut(&root)
		&& seen.day == day
		&& seen.today.saturating_add(incoming) <= caps.day
		&& seen.total.saturating_add(incoming) <= caps.kind
	{
		seen.today += incoming;
		seen.total += incoming;
		return true;
	}
	let day = OsStr::new(day);
	let mut files = stored(data_dir, bucket);
	if !free(&mut files, bucket, day, incoming, caps, held) {
		room.remove(&root);
		warn_refused(bucket, day, incoming);
		return false;
	}
	let today = files.iter().filter(|file| file.day == day);
	let seen = Totals {
		day: day.to_os_string(),
		today: today.map(|file| file.len).sum::<u64>() + incoming,
		total: files.iter().map(|file| file.len).sum::<u64>() + incoming,
	};
	room.insert(root, seen);
	true
}

/// Take out of `files`, and off the disk, what has to go for `incoming` bytes
/// of `day` to fit. A file that cannot be removed is passed over for the next
/// one; `false` when in the end there is no room.
fn free(
	files: &mut Vec<Stored>,
	bucket: &str,
	day: &OsStr,
	incoming: u64,
	caps: Caps,
	held: Option<(&Path, &File)>,
) -> bool {
	static STUCK: Logged = LazyLock::new(Mutex::default);
	let (mut removed, mut freed) = (0_usize, 0_u64);
	let done = 'plan: loop {
		let Some(leaving) = leaving(files, day, incoming, caps, removed > 0) else {
			break false;
		};
		for path in leaving {
			let gone = match held {
				Some((target, file)) if target == path => file.set_len(0),
				_ => std::fs::remove_file(&path),
			};
			let Some(index) = files.iter().position(|file| file.path == path) else {
				continue;
			};
			if let Err(error) = gone
				&& error.kind() != std::io::ErrorKind::NotFound
			{
				if first_time(&STUCK, bucket, path.as_os_str()) {
					tracing::warn!(bucket, %error, "a stored report cannot be removed");
				}
				files[index].stuck = true;
				continue 'plan;
			}
			freed += files.swap_remove(index).len;
			removed += 1;
		}
		break true;
	};
	if removed > 0 {
		tracing::warn!(
			bucket,
			removed,
			freed,
			"report store full: largest reports removed"
		);
	}
	done
}

/// The files that have to go for `incoming` bytes of `day` to fit; `None`
/// when removing them is not enough, or, unless a removal has `begun`, the
/// first is smaller than `incoming`.
fn leaving(
	files: &[Stored],
	day: &OsStr,
	incoming: u64,
	caps: Caps,
	begun: bool,
) -> Option<Vec<PathBuf>> {
	let mut total: u64 = files.iter().map(|file| file.len).sum();
	let mut today: u64 = files
		.iter()
		.filter(|file| file.day == day)
		.map(|file| file.len)
		.sum();
	let mut left: Vec<&Stored> = files.iter().filter(|file| !file.stuck).collect();
	let mut leaving = Vec::new();
	loop {
		let within = if today.saturating_add(incoming) > caps.day {
			Some(day)
		} else if total.saturating_add(incoming) > caps.kind {
			None
		} else {
			return Some(leaving);
		};
		let index = next_to_go(&left, within)
			.filter(|&index| begun || !leaving.is_empty() || left[index].len >= incoming)?;
		let file = left.swap_remove(index);
		total -= file.len;
		if file.day == day {
			today -= file.len;
		}
		leaving.push(file.path.clone());
	}
}

/// The index of the file to remove next: the largest one of the day `within`,
/// or else of the day that holds most bytes. Ties go to the newest.
fn next_to_go(files: &[&Stored], within: Option<&OsStr>) -> Option<usize> {
	let day = match within {
		Some(day) => day,
		None => {
			let mut days: HashMap<&OsStr, u64> = HashMap::new();
			for file in files {
				*days.entry(&file.day).or_default() += file.len;
			}
			days.into_iter().max_by_key(|&(day, bytes)| (bytes, day))?.0
		}
	};
	files
		.iter()
		.enumerate()
		.filter(|(_, file)| file.day == day)
		.max_by_key(|(_, file)| (file.len, file.written))
		.map(|(index, _)| index)
}

/// Which kinds of report and days already had a line in the log.
type Logged = LazyLock<Mutex<HashSet<(String, OsString)>>>;

/// Whether this is the first time `bucket` and `day` are seen in `logged`.
fn first_time(logged: &Logged, bucket: &str, day: &OsStr) -> bool {
	logged
		.lock()
		.unwrap_or_else(std::sync::PoisonError::into_inner)
		.insert((bucket.to_string(), day.to_os_string()))
}

/// Log that a report was not stored, once per bucket and day.
fn warn_refused(bucket: &str, day: &OsStr, incoming: u64) {
	static WARNED: Logged = LazyLock::new(Mutex::default);
	if first_time(&WARNED, bucket, day) {
		tracing::warn!(
			bucket,
			bytes = incoming,
			"report store full: a report larger than what it would replace is not stored"
		);
	}
}

/// Log that the wait for the store ran out, once per bucket and day.
pub(super) fn warn_busy(bucket: &str, day: &str) {
	static WARNED: Logged = LazyLock::new(Mutex::default);
	if first_time(&WARNED, bucket, OsStr::new(day)) {
		tracing::warn!(bucket, "report store busy: a report is not stored");
	}
}

/// Every file of one bucket of reports. Links are not followed.
fn stored(data_dir: &Path, bucket: &str) -> Vec<Stored> {
	let mut files = Vec::new();
	let root = data_dir.join("reports").join(bucket);
	let Ok(root) = contained(data_dir, &root) else {
		return files;
	};
	let Ok(days) = std::fs::read_dir(root) else {
		return files;
	};
	for day in days.flatten() {
		if !day.file_type().is_ok_and(|kind| kind.is_dir()) {
			continue;
		}
		let Ok(entries) = std::fs::read_dir(day.path()) else {
			continue;
		};
		for entry in entries.flatten() {
			let Ok(metadata) = entry.metadata() else {
				continue;
			};
			if metadata.is_file() {
				files.push(Stored {
					day: day.file_name(),
					written: metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH),
					path: entry.path(),
					len: metadata.len(),
					stuck: false,
				});
			}
		}
	}
	files
}

#[cfg(test)]
mod tests;
