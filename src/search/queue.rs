//! Disk queues of pending work for one account's index: messages to index, and
//! messages to remove. Both are plain text, one line per message: the id, a
//! space, then the mailbox the message is in (empty for a removal). Filling a
//! queue never waits for the indexer.

use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::Duration;

use uuid::Uuid;

use super::segments;
use super::{MessageKey, SearchError};
use crate::storage::lock::FileLock;
use crate::util::blocking::may_block;
use crate::util::fs_walk::{rooted, rooted_write};

/// The lock that serialises the pushes and the takes of one account's queues,
/// in the same process or another one.
const LOCK: &str = "queue.lock";

/// How long a push waits for the queue lock before it gives up; the account is
/// then marked for a rebuild. A push holds the lock for microseconds.
pub const QUEUE_LOCK_WAIT: Duration = Duration::from_millis(250);

/// Lines one queue may hold, at the shortest a line can be (an id and a
/// newline, 37 bytes). Past it the queue is not written and the account is
/// marked for a rebuild. A longer line uses the byte budget sooner, so no
/// queue holds more than 100,000 lines.
pub const MAX_LINES: u64 = 100_000;
const MAX_BYTES: u64 = MAX_LINES * 37;

/// Which queue a line goes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lane {
	/// Messages to read and index.
	Pending,
	/// Messages to remove from the index.
	Removed,
}

impl Lane {
	fn file(self) -> &'static str {
		match self {
			Self::Pending => "queue",
			Self::Removed => "removed",
		}
	}
}

/// One queued message: its id and the mailbox it was stored in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Queued {
	/// The message id.
	pub id: MessageKey,
	/// The mailbox name, empty for a removal.
	pub mailbox: String,
}

/// Append `message` in `mailbox` to `lane` of the account whose root is `root`.
/// A line cut off by a crash is ended first, so the new id starts its own line.
/// No fsync: a crash may lose the last line, which a rebuild repairs.
///
/// The lock is waited for at most [`QUEUE_LOCK_WAIT`], since a push holds it
/// for microseconds; the wait runs off the runtime worker.
///
/// # Errors
/// When the directory or the file cannot be written, or the queue lock is still
/// busy at the end of the wait.
pub fn push(
	root: &Path,
	account: &str,
	lane: Lane,
	message: MessageKey,
	mailbox: &str,
) -> Result<(), SearchError> {
	if !super::enabled() || super::rebuild::is_disabled(root) || super::rebuild::too_large(root) {
		return Ok(());
	}
	// The lock and the file work are one blocking section.
	may_block(|| append_line(root, account, lane, message, mailbox))
}

/// The blocking part of [`push`].
fn append_line(
	root: &Path,
	account: &str,
	lane: Lane,
	message: MessageKey,
	mailbox: &str,
) -> Result<(), SearchError> {
	let dir = segments::dir(root);
	rooted_write::create_dir_all(root, &dir)?;
	let _held = FileLock::acquire_within(&dir.join(LOCK), QUEUE_LOCK_WAIT)?;
	// Asked again under the lock: turning the account off empties the queues
	// after it writes the marker.
	if super::rebuild::is_disabled(root) || super::rebuild::too_large(root) {
		return Ok(());
	}
	let path = dir.join(lane.file());
	let size = match rooted_write::metadata(root, &path) {
		Ok(meta) => meta.len(),
		Err(error) if error.kind() == ErrorKind::NotFound => 0,
		Err(error) => return Err(error.into()),
	};
	let cut = size > 0 && !ends_in_newline(root, &path)?;
	let line = format!("{}{message} {mailbox}\n", if cut { "\n" } else { "" });
	if size + line.len() as u64 > MAX_BYTES {
		segments::mark_rebuild(root)?;
		tracing::warn!(
			event = "search.queue_full",
			account = %crate::log_id::account(account),
			"the search queue is full; the account is marked for a rebuild"
		);
		return Ok(());
	}
	let mut file = rooted_write::open_append(root, &path)?;
	file.write_all(line.as_bytes())?;
	Ok(())
}

/// Whether the file `name` of the index folder belongs to the queues.
pub(super) fn owns(name: &str) -> bool {
	name.contains("queue") || name.contains("removed")
}

/// Remove the queue files of the account, under the queue lock.
pub(super) fn clear(root: &Path) -> Result<(), SearchError> {
	let dir = segments::dir(root);
	let _held = FileLock::acquire_bounded(&dir.join(LOCK))?;
	for name in super::rebuild::entries(root)? {
		if name != LOCK && owns(&name) {
			segments::remove(root, &name)?;
		}
	}
	Ok(())
}

/// Whether the queue file at `path` ends in a newline. The caller holds the
/// queue lock and has seen the file non-empty.
fn ends_in_newline(root: &Path, path: &Path) -> Result<bool, SearchError> {
	let mut file = rooted_write::open_read(root, path)?;
	file.seek(SeekFrom::End(-1))?;
	let mut last = [0u8; 1];
	file.read_exact(&mut last)?;
	Ok(last[0] == b'\n')
}

/// Queue `message` of `account` (data directory `data_dir`) in `mailbox` for
/// indexing. Never fails the caller and never waits for the queue lock: when
/// the push fails, the account is marked for a rebuild, which lists every
/// message and so indexes this one too.
pub fn enqueue_for_account(data_dir: &Path, account: &str, mailbox: &str, message: MessageKey) {
	if let Some(root) = account_root(data_dir, account) {
		queue_or_rebuild(&root, account, Lane::Pending, message, mailbox);
	}
}

/// Queue `message` of `account` for removal from its index. Never fails the
/// caller; a failed push marks the account for a rebuild, which drops it.
pub fn remove_for_account(data_dir: &Path, account: &str, message: MessageKey) {
	if let Some(root) = account_root(data_dir, account) {
		queue_or_rebuild(&root, account, Lane::Removed, message, "");
	}
}

fn queue_or_rebuild(root: &Path, account: &str, lane: Lane, message: MessageKey, mailbox: &str) {
	if let Err(error) = push(root, account, lane, message, mailbox) {
		log_failed(account, &error);
		if let Err(error) = segments::mark_rebuild(root) {
			log_failed(account, &error);
		}
	}
}

fn account_root(
	data_dir: &Path,
	account: &str,
) -> Option<crate::util::path_component::AccountRoot> {
	if !super::enabled() {
		return None;
	}
	let name = crate::util::path_component::AccountName::new(account).ok()?;
	name.root(data_dir).ok()
}

fn log_failed(account: &str, error: &SearchError) {
	tracing::warn!(
		event = "search.enqueue_failed",
		account = %crate::log_id::account(account),
		"the change was not queued for the search index: {error}"
	);
}

/// The size of what [`pending_ids`] reads.
pub(super) fn pending_bytes(root: &Path) -> Result<u64, SearchError> {
	let dir = segments::dir(root);
	let mut bytes = 0;
	for name in PENDING_FILES {
		match rooted_write::metadata(root, &dir.join(name)) {
			Ok(file) => bytes += file.len(),
			Err(error) if error.kind() == ErrorKind::NotFound => {}
			Err(error) => return Err(error.into()),
		}
	}
	Ok(bytes)
}

/// The pending lane and the take of it a pass has not finished.
const PENDING_FILES: [&str; 2] = ["queue", "queue.taking"];

/// The ids waiting in the pending lane, without taking them: the queue file and
/// a take that a crash cut off. These messages are not in the index yet, so a
/// search must scan them.
///
/// # Errors
/// When a queue file exists and cannot be read.
pub fn pending_ids(root: &Path) -> Result<Vec<MessageKey>, SearchError> {
	let dir = segments::dir(root);
	let mut ids = Vec::new();
	for name in PENDING_FILES {
		if let Some(bytes) = read_optional(root, &dir.join(name))? {
			ids.extend(parse(&bytes).into_iter().map(|queued| queued.id));
		}
	}
	Ok(ids)
}

/// Read `lane` and move its lines to the take file, which keeps them until
/// [`finish`] runs after the index holds them. A line from an earlier take that
/// a crash cut off is returned too. A missing queue is an empty list.
///
/// # Errors
/// When a file exists and cannot be read or written.
pub fn take(root: &Path, lane: Lane) -> Result<Vec<Queued>, SearchError> {
	let dir = segments::dir(root);
	match rooted_write::metadata(root, &dir) {
		Ok(_) => {}
		Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
		Err(error) => return Err(error.into()),
	}
	let _held = FileLock::acquire_bounded(&dir.join(LOCK))?;
	let live = dir.join(lane.file());
	let taking = dir.join(format!("{}.taking", lane.file()));
	let previous = read_optional(root, &taking)?.unwrap_or_default();
	let fresh = match read_optional(root, &live)? {
		Some(bytes) => bytes,
		None => return Ok(parse(&previous)),
	};
	// The take file gets the lines before the live queue loses them, so a
	// crash between the two writes repeats lines and never drops one.
	let mut kept = previous;
	// A line from an earlier take that a crash cut off gets its newline
	// here, so the first fresh identifier stays whole.
	if kept.last().is_some_and(|byte| *byte != b'\n') {
		kept.push(b'\n');
	}
	// What failed passes left and what is new share one bound: past it the
	// account is given up and a search scans.
	if kept.len().saturating_add(fresh.len()) > MAX_BYTES as usize {
		return Err(SearchError::Full);
	}
	kept.extend_from_slice(&fresh);
	rooted_write::write_atomic(root, &taking, &kept)?;
	rooted_write::remove_file(root, &live)?;
	Ok(parse(&kept))
}

/// Drop the lines [`take`] returned for `lane`. Called once the index holds
/// them; a missing take file is not an error.
///
/// # Errors
/// When the take file exists and cannot be removed.
pub fn finish(root: &Path, lane: Lane) -> Result<(), SearchError> {
	let taking = segments::dir(root).join(format!("{}.taking", lane.file()));
	match rooted_write::remove_file(root, &taking) {
		Ok(()) => Ok(()),
		Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
		Err(error) => Err(error.into()),
	}
}

fn read_optional(root: &Path, path: &Path) -> Result<Option<Vec<u8>>, SearchError> {
	let file = match rooted::open(root, path) {
		Ok(file) => file,
		Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
		Err(error) => return Err(error.into()),
	};
	let mut bytes = Vec::new();
	file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
	if bytes.len() as u64 > MAX_BYTES {
		return Err(SearchError::Full);
	}
	Ok(Some(bytes))
}

/// The entries of the lines that parse. A line that does not is skipped.
pub(super) fn parse(bytes: &[u8]) -> Vec<Queued> {
	String::from_utf8_lossy(bytes)
		.lines()
		.filter_map(|line| {
			let (id, mailbox) = line.split_once(' ').unwrap_or((line, ""));
			Some(Queued {
				id: Uuid::parse_str(id).ok()?,
				mailbox: mailbox.to_string(),
			})
		})
		.collect()
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn a_pushed_id_is_taken_once_and_the_queue_is_empty_after() {
		let dir = tempfile::tempdir().expect("tempdir");
		let id = Uuid::from_u128(5);
		super::super::set_enabled(true);
		push(dir.path(), "a", Lane::Pending, id, "INBOX").expect("push");
		let taken = take(dir.path(), Lane::Pending).expect("take");
		assert_eq!(taken.iter().map(|q| q.id).collect::<Vec<_>>(), vec![id]);
		assert_eq!(taken.first().map(|q| q.mailbox.as_str()), Some("INBOX"));
		finish(dir.path(), Lane::Pending).expect("finish");
		assert!(take(dir.path(), Lane::Pending).expect("take").is_empty());
	}

	#[test]
	fn taken_lines_come_back_until_finished_so_a_crash_loses_none() {
		let dir = tempfile::tempdir().expect("tempdir");
		let id = Uuid::from_u128(6);
		super::super::set_enabled(true);
		push(dir.path(), "a", Lane::Pending, id, "INBOX").expect("push");
		let taken = take(dir.path(), Lane::Pending).expect("take");
		assert_eq!(taken.iter().map(|q| q.id).collect::<Vec<_>>(), vec![id]);
		// The process dies here, before the index write: the next take sees it.
		let again = take(dir.path(), Lane::Pending).expect("take again");
		assert_eq!(again.iter().map(|q| q.id).collect::<Vec<_>>(), vec![id]);
		finish(dir.path(), Lane::Pending).expect("finish");
		assert!(take(dir.path(), Lane::Pending).expect("take").is_empty());
	}

	#[test]
	fn take_on_a_missing_queue_is_empty() {
		let dir = tempfile::tempdir().expect("tempdir");
		assert!(take(dir.path(), Lane::Pending).expect("take").is_empty());
	}

	#[test]
	fn a_queue_past_its_cap_is_not_written_and_the_account_is_marked() {
		super::super::set_enabled(true);
		let dir = tempfile::tempdir().expect("tempdir");
		let path = segments::dir(dir.path()).join(Lane::Pending.file());
		std::fs::create_dir_all(segments::dir(dir.path())).expect("dir");
		let full = vec![b'x'; MAX_BYTES as usize];
		std::fs::write(&path, &full).expect("fill");
		push(dir.path(), "a", Lane::Pending, Uuid::from_u128(1), "INBOX").expect("push");
		assert_eq!(
			std::fs::metadata(&path).expect("meta").len(),
			full.len() as u64
		);
		assert!(crate::search::needs_rebuild(dir.path()));
	}

	#[test]
	fn a_queue_holds_only_the_ids_pushed_to_it() {
		super::super::set_enabled(true);
		let a = tempfile::tempdir().expect("tempdir");
		let b = tempfile::tempdir().expect("tempdir");
		push(a.path(), "a", Lane::Pending, Uuid::from_u128(1), "INBOX").expect("push");
		assert!(take(b.path(), Lane::Pending).expect("take").is_empty());
	}

	#[test]
	fn a_take_after_a_cut_off_take_returns_the_old_lines_first_and_keeps_both() {
		super::super::set_enabled(true);
		let dir = tempfile::tempdir().expect("tempdir");
		let old = Uuid::from_u128(7);
		let fresh = Uuid::from_u128(8);
		let queue_dir = segments::dir(dir.path());
		std::fs::create_dir_all(&queue_dir).expect("dir");
		std::fs::write(queue_dir.join("queue.taking"), format!("{old} INBOX\n"))
			.expect("cut off take");
		push(dir.path(), "a", Lane::Pending, fresh, "INBOX").expect("push");
		let taken = take(dir.path(), Lane::Pending).expect("take");
		assert_eq!(
			taken.iter().map(|q| q.id).collect::<Vec<_>>(),
			vec![old, fresh]
		);
		let kept = std::fs::read_to_string(queue_dir.join("queue.taking")).expect("taking");
		assert_eq!(kept.lines().count(), 2);
		assert!(!queue_dir.join("queue").exists());
	}

	#[test]
	fn a_push_and_a_take_wait_for_the_queue_lock_and_are_refused_when_it_is_held() {
		super::super::set_enabled(true);
		let dir = tempfile::tempdir().expect("tempdir");
		let queue_dir = segments::dir(dir.path());
		std::fs::create_dir_all(&queue_dir).expect("dir");
		let _held = FileLock::acquire(&queue_dir.join(LOCK)).expect("hold the lock");
		let id = Uuid::from_u128(9);
		assert!(push(dir.path(), "a", Lane::Pending, id, "INBOX").is_err());
		assert!(!queue_dir.join(Lane::Pending.file()).exists());
		std::fs::write(
			queue_dir.join(Lane::Pending.file()),
			format!("{id} INBOX\n"),
		)
		.expect("queued");
		assert!(take(dir.path(), Lane::Pending).is_err());
		assert!(queue_dir.join(Lane::Pending.file()).exists());
	}

	#[test]
	fn a_line_cut_off_by_a_crash_does_not_swallow_the_next_id() {
		super::super::set_enabled(true);
		let dir = tempfile::tempdir().expect("tempdir");
		let cut = Uuid::from_u128(10).to_string();
		let queue_dir = segments::dir(dir.path());
		std::fs::create_dir_all(&queue_dir).expect("dir");
		std::fs::write(queue_dir.join(Lane::Pending.file()), &cut[..10]).expect("cut line");
		let fresh = Uuid::from_u128(11);
		push(dir.path(), "a", Lane::Pending, fresh, "INBOX").expect("push");
		let taken = take(dir.path(), Lane::Pending).expect("take");
		assert_eq!(taken.iter().map(|q| q.id).collect::<Vec<_>>(), vec![fresh]);
	}

	#[test]
	fn a_take_kept_after_a_cut_line_does_not_swallow_the_next_id() {
		super::super::set_enabled(true);
		let dir = tempfile::tempdir().expect("tempdir");
		let cut = Uuid::from_u128(10).to_string();
		let queue_dir = segments::dir(dir.path());
		std::fs::create_dir_all(&queue_dir).expect("dir");
		std::fs::write(queue_dir.join(Lane::Pending.file()), &cut[..10]).expect("cut line");
		// The first take's index write fails, so its batch stays in the take file.
		let _lost = take(dir.path(), Lane::Pending).expect("first take");
		let fresh = Uuid::from_u128(11);
		push(dir.path(), "a", Lane::Pending, fresh, "INBOX").expect("push");
		let taken = take(dir.path(), Lane::Pending).expect("second take");
		assert_eq!(taken.iter().map(|q| q.id).collect::<Vec<_>>(), vec![fresh]);
	}

	#[test]
	fn a_push_that_finds_the_lock_busy_past_its_wait_marks_a_rebuild() {
		super::super::set_enabled(true);
		let dir = tempfile::tempdir().expect("tempdir");
		let queue_dir = segments::dir(dir.path());
		std::fs::create_dir_all(&queue_dir).expect("dir");
		let _held = FileLock::acquire(&queue_dir.join(LOCK)).expect("hold the lock");
		let started = std::time::Instant::now();
		queue_or_rebuild(dir.path(), "a", Lane::Pending, Uuid::from_u128(10), "INBOX");
		assert!(started.elapsed() >= QUEUE_LOCK_WAIT);
		assert!(started.elapsed() < crate::storage::lock::BOUNDED_WAIT);
		assert!(!queue_dir.join(Lane::Pending.file()).exists());
		assert!(crate::search::needs_rebuild(dir.path()));
	}

	#[test]
	fn pushes_from_eight_threads_and_a_take_see_every_id_once_without_a_rebuild() {
		super::super::set_enabled(true);
		let dir = tempfile::tempdir().expect("tempdir");
		let root = std::sync::Arc::new(dir.path().to_path_buf());
		let pushers: Vec<_> = (0..8u128)
			.map(|thread| {
				let root = std::sync::Arc::clone(&root);
				std::thread::spawn(move || {
					for step in 0..50u128 {
						let id = Uuid::from_u128(1_000 + thread * 100 + step);
						queue_or_rebuild(&root, "a", Lane::Pending, id, "INBOX");
					}
				})
			})
			.collect();
		let mut seen = Vec::new();
		while pushers.iter().any(|pusher| !pusher.is_finished()) {
			seen.extend(
				take(&root, Lane::Pending)
					.expect("take")
					.into_iter()
					.map(|queued| queued.id),
			);
			finish(&root, Lane::Pending).expect("finish");
		}
		for pusher in pushers {
			pusher.join().expect("pusher");
		}
		seen.extend(
			take(&root, Lane::Pending)
				.expect("take")
				.into_iter()
				.map(|queued| queued.id),
		);
		finish(&root, Lane::Pending).expect("finish");
		let mut unique = seen.clone();
		unique.sort();
		unique.dedup();
		assert_eq!(seen.len(), 400, "every id is taken");
		assert_eq!(unique.len(), 400, "no id is taken twice");
		assert!(!crate::search::needs_rebuild(&root));
	}

	#[test]
	fn what_failed_takes_left_and_the_live_queue_share_one_cap() {
		super::super::set_enabled(true);
		let dir = tempfile::tempdir().expect("tempdir");
		let queue_dir = segments::dir(dir.path());
		std::fs::create_dir_all(&queue_dir).expect("dir");
		let line = format!("{} INBOX\n", Uuid::from_u128(1));
		// Each file is within the cap; three takes of them would not be.
		let half = line.repeat(MAX_BYTES as usize / 2 / line.len());
		let taking = queue_dir.join("queue.taking");
		for _ in 0..2 {
			std::fs::write(queue_dir.join("queue"), &half).expect("live");
			take(dir.path(), Lane::Pending).expect("within the cap");
		}
		let held = std::fs::metadata(&taking).expect("taking").len();
		std::fs::write(queue_dir.join("queue"), &half).expect("live");
		let over = take(dir.path(), Lane::Pending);
		assert!(matches!(over, Err(SearchError::Full)));
		assert_eq!(std::fs::metadata(&taking).expect("taking").len(), held);
	}

	#[test]
	fn a_take_file_past_the_cap_is_refused() {
		let dir = tempfile::tempdir().expect("tempdir");
		let queue_dir = segments::dir(dir.path());
		std::fs::create_dir_all(&queue_dir).expect("dir");
		let past = vec![b'x'; MAX_BYTES as usize + 1];
		std::fs::write(queue_dir.join("queue.taking"), past).expect("fill");
		let taken = take(dir.path(), Lane::Pending);
		assert!(matches!(taken, Err(SearchError::Full)));
	}
}
