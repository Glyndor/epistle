//! Mod-sequence sidecar storage for CONDSTORE (RFC 7162).
//!
//! Each message carries its last-change mod-sequence in `<id>.modseq`; the
//! mailbox's monotonic counter lives in `.modseqctr`. The counter is shared by
//! every session that stores a flag in the mailbox, so it advances under an
//! advisory lock on `.modseq_lock`: two STOREs at the same time must never
//! hand out the same mod-sequence.

use std::path::Path;

use crate::util::fs_walk::rooted_write;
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

/// Stamp a message with `modseq`, crash-safely.
pub(super) fn write_message(
	root: &Path,
	account_dir: &Path,
	id: Uuid,
	modseq: u64,
) -> std::io::Result<()> {
	let path = message_file(account_dir, id, MessageExt::Modseq)?;
	rooted_write::write_atomic(root, &path, modseq.to_string().as_bytes())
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
	next_counter_locked(root, account_dir)
}

/// [`next_counter`] for a caller that already holds [`lock`] on this mailbox.
///
/// The lock is not re-taken (a second handle on the same file would wait for
/// the first one forever), so calling this without the lock reopens the race
/// [`next_counter`] closes.
pub(super) fn next_counter_locked(root: &Path, account_dir: &Path) -> std::io::Result<u64> {
	// An exhausted counter is an error: wrapping would hand out a value a
	// client already holds, and zero is not a valid mod-sequence.
	let next = read_counter(root, account_dir)
		.checked_add(1)
		.ok_or_else(|| std::io::Error::other("the mod-sequence counter is exhausted"))?;
	let path = state_file(account_dir, StateFile::ModseqCounter)?;
	rooted_write::write_atomic(root, &path, next.to_string().as_bytes())?;
	Ok(next)
}

/// Take the mailbox's mod-sequence lock: an exclusive advisory lock on
/// `.modseq_lock`, released when the returned file is dropped.
///
/// The name cannot be a message file: a message's files are `<id><ext>`, and
/// this one starts with a dot.
pub(super) fn lock(root: &Path, account_dir: &Path) -> std::io::Result<std::fs::File> {
	let file = rooted_write::open_lock(root, &state_file(account_dir, StateFile::ModseqLock)?)?;
	file.lock()?;
	Ok(file)
}

#[cfg(test)]
mod tests;
