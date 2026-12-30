//! Mod-sequence sidecar storage for CONDSTORE (RFC 7162).
//!
//! Each message carries its last-change mod-sequence in `<id>.modseq`; the
//! mailbox's monotonic counter lives in `.modseqctr`. The counter is shared by
//! every session that stores a flag in the mailbox, so it advances under an
//! advisory lock on `.modseq_lock`: two STOREs at the same time must never
//! hand out the same mod-sequence.

use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::util::fs_walk::rooted_write::{self, Durability};
use crate::util::path_component::{MessageExt, StateFile, message_file, state_file};
use uuid::Uuid;

/// A message's stored mod-sequence, or 1 when none has been recorded.
pub(super) fn read_message(root: &Path, account_dir: &Path, id: Uuid) -> u64 {
	message_file(account_dir, id, MessageExt::Modseq)
		.and_then(|path| crate::util::fs_walk::rooted::read_to_string(root, path))
		.ok()
		.and_then(|s| s.trim().parse().ok())
		.unwrap_or(1)
}

/// Stamp a message with `modseq`, crash-safely, with the sync chosen by
/// `durability`.
pub(super) fn write_message(
	root: &Path,
	account_dir: &Path,
	id: Uuid,
	modseq: u64,
	durability: Durability,
) -> std::io::Result<()> {
	let path = message_file(account_dir, id, MessageExt::Modseq)?;
	rooted_write::write_atomic_with(root, &path, modseq.to_string().as_bytes(), durability)
}

/// The mailbox mod-sequence counter (`.modseqctr`), 1 when absent.
pub(super) fn read_counter(root: &Path, account_dir: &Path) -> u64 {
	state_file(account_dir, StateFile::ModseqCounter)
		.and_then(|path| crate::util::fs_walk::rooted::read_to_string(root, path))
		.ok()
		.and_then(|s| s.trim().parse().ok())
		.unwrap_or(1)
}

/// Advance and persist the mailbox counter, returning the new value.
///
/// The read, the increment and the write run under the mailbox's mod-sequence
/// lock. Two STOREs of one mailbox at the same time would otherwise read the
/// same counter and hand out the same mod-sequence — RFC 7162 wants strictly
/// increasing values — and the second rename would fail with ENOENT, so the
/// client would be told the flags could not be stored although they were.
///
/// When the lock cannot be taken the call fails and the counter stays as it
/// was: a value is never handed out without the lock.
///
/// A caller that must keep the lock beyond the increment (a STORE publishes
/// the counter, the message stamp and the flags as one step) takes it with
/// [`lock`] and calls [`next_counter_locked`] instead.
pub(super) fn next_counter(root: &Path, account_dir: &Path) -> std::io::Result<u64> {
	// The guard is held until the end of the function: the counter must not
	// advance between the read and the write.
	let _guard = lock(root, account_dir)?;
	next_counter_locked(root, account_dir, Durability::Each)
}

/// [`next_counter`] for a caller that already holds [`lock`] on this mailbox,
/// with the sync of the counter chosen by `durability`.
///
/// The lock is not re-taken (a second handle on the same file would wait for
/// the first one forever), so calling this without the lock reopens the race
/// [`next_counter`] closes.
pub(super) fn next_counter_locked(
	root: &Path,
	account_dir: &Path,
	durability: Durability,
) -> std::io::Result<u64> {
	// An exhausted counter is an error: wrapping would hand out a value a
	// client already holds, and zero is not a valid mod-sequence.
	let next = read_counter(root, account_dir)
		.checked_add(1)
		.ok_or_else(|| std::io::Error::other("the mod-sequence counter is exhausted"))?;
	let path = state_file(account_dir, StateFile::ModseqCounter)?;
	rooted_write::write_atomic_with(root, &path, next.to_string().as_bytes(), durability)?;
	Ok(next)
}

/// Make the new message `id` of `account_dir` visible under the next
/// mod-sequence of that mailbox. Under the mailbox's mod-sequence lock the
/// counter advances, the message is stamped with the value, and `publish` runs
/// to rename the message into place. The lock is held through the rename, so
/// two new messages of one mailbox become visible in the order of their
/// mod-sequences, and a client that asks CHANGEDSINCE never misses one that
/// was numbered first.
///
/// The stamp is written without a sync of its own: the caller makes it durable
/// with [`rooted_write::sync_deferred`] before it reports the message stored.
/// When `publish` fails the stamp is removed.
///
/// The caller must not hold the lock, and `publish` must not take it.
pub(crate) fn publish_new(
	root: &Path,
	account_dir: &Path,
	id: Uuid,
	publish: impl FnOnce() -> std::io::Result<()>,
) -> std::io::Result<()> {
	let _guard = lock(root, account_dir)?;
	let modseq = next_counter_locked(root, account_dir, Durability::Deferred)?;
	write_message(root, account_dir, id, modseq, Durability::Deferred)?;
	let published = publish();
	if published.is_err()
		&& let Ok(path) = message_file(account_dir, id, MessageExt::Modseq)
	{
		let _ = rooted_write::remove_file(root, &path);
	}
	published
}

/// Take the mailbox's mod-sequence lock: an exclusive advisory lock on
/// `.modseq_lock`, released when the returned file is dropped.
///
/// The name cannot be a message file: a message's files are `<id><ext>`, and
/// this one starts with a dot.
///
/// A lock file removed or replaced while it was waited for is not the lock any
/// more: the file taken is checked against the name once held, and taken again
/// when they differ. A folder that does not exist is NotFound. A lock still
/// held by another after [`crate::storage::lock::LOCK_WAIT`] is `TimedOut`.
pub(crate) fn lock(root: &Path, account_dir: &Path) -> std::io::Result<std::fs::File> {
	let path = state_file(account_dir, StateFile::ModseqLock)?;
	// One deadline for every attempt: a file replaced again and again does not
	// restart the wait.
	let deadline = std::time::Instant::now() + crate::storage::lock::LOCK_WAIT;
	for _ in 0..LOCK_ATTEMPTS {
		let file = rooted_write::open_lock(root, &path)?;
		crate::storage::lock::lock_open_by(&file, &path, false, deadline)?;
		if is_at(root, &path, &file)? {
			return Ok(file);
		}
	}
	Err(std::io::Error::new(
		std::io::ErrorKind::WouldBlock,
		"the mod-sequence lock file was replaced again and again while it was waited for",
	))
}

/// [`lock`] for a reader that goes on without the lock when there is no
/// folder to lock (no directory yet). Every other failure is an error, never a
/// reason to read or publish unlocked.
pub(super) fn lock_unless_busy(
	root: &Path,
	account_dir: &Path,
) -> std::io::Result<Option<std::fs::File>> {
	match lock(root, account_dir) {
		Ok(file) => Ok(Some(file)),
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
		Err(error) => Err(error),
	}
}

/// How many times [`lock`] opens and locks the file again before it gives up.
const LOCK_ATTEMPTS: usize = 8;

/// Whether `path` under `root` still names the file `held`, by device and
/// inode, without following a link at the name.
fn is_at(root: &Path, path: &Path, held: &std::fs::File) -> std::io::Result<bool> {
	let held = held.metadata()?;
	match rooted_write::metadata(root, path) {
		Ok(now) => Ok(now.dev() == held.dev() && now.ino() == held.ino()),
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
		Err(error) => Err(error),
	}
}

#[cfg(test)]
mod tests;
