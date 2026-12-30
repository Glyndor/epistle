//! Persistent IMAP UIDs (RFC 3501 §2.3.1.1).
//!
//! Each message's UID is stored in a `<id>.uid` sidecar, assigned from the
//! mailbox's monotonic counter in `.uidnext` on first sight. Unlike positional
//! UIDs, these stay stable across expunges and sessions, which clients rely on.
//!
//! The counter and the sidecars are shared by every scan of the mailbox, so
//! the assignment runs under an advisory lock on `.uid_lock`: two scans at the
//! same time would otherwise hand the same UID to two different messages,
//! which RFC 3501 §2.3.1.1 forbids.

use std::path::Path;

use crate::util::fs_walk::rooted_write::{self, Durability};
use crate::util::path_component::{MessageExt, StateFile, message_file, state_file};
use uuid::Uuid;

/// The UID persisted for `id`, or `None` if it has not been assigned yet.
pub(super) fn read_message(root: &Path, account_dir: &Path, id: Uuid) -> Option<u32> {
	message_file(account_dir, id, MessageExt::Uid)
		.and_then(|path| crate::util::fs_walk::rooted::read_to_string(root, path))
		.ok()
		.and_then(|text| text.trim().parse().ok())
}

/// Persist `uid` as message `id`'s UID, with the sync chosen by `durability`.
pub(super) fn write_message(
	root: &Path,
	account_dir: &Path,
	id: Uuid,
	uid: u32,
	durability: Durability,
) -> std::io::Result<()> {
	let path = message_file(account_dir, id, MessageExt::Uid)?;
	rooted_write::write_atomic_with(root, &path, uid.to_string().as_bytes(), durability)
}

/// The mailbox UID counter (`.uidnext`), 0 when absent (no UID assigned yet).
pub(super) fn read_counter(root: &Path, account_dir: &Path) -> u32 {
	state_file(account_dir, StateFile::UidNext)
		.and_then(|path| crate::util::fs_walk::rooted::read_to_string(root, path))
		.ok()
		.and_then(|text| text.trim().parse().ok())
		.unwrap_or(0)
}

/// Persist the mailbox UID counter.
pub(super) fn write_counter(root: &Path, account_dir: &Path, value: u32) -> std::io::Result<()> {
	let path = state_file(account_dir, StateFile::UidNext)?;
	rooted_write::write_atomic(root, &path, value.to_string().as_bytes())
}

/// The UID of every message in `ids`, in that order, assigning the ones that
/// have none yet.
///
/// The UIDs already persisted are read first without any lock: a mailbox
/// whose messages all have a UID is only read, and the lock is never taken.
/// When some message has none, the mailbox's UID lock is taken, the counter
/// and the missing UIDs are read again under it — a sibling scan may have
/// assigned some of them in the meantime — and the ones still missing are
/// assigned from that counter, in the order given.
///
/// A sidecar or counter that cannot be written fails the call, and no UID is
/// returned for a message whose UID was not recorded. The next call assigns
/// from the largest UID the sidecars hold, so a UID is never handed out twice.
///
/// The sidecars of a call that assigns are synced once, before the counter
/// is written and before the UIDs are returned, so a UID that was announced
/// is still on its sidecar after a power failure.
pub(super) fn resolve_uids(
	root: &Path,
	account_dir: &Path,
	ids: &[Uuid],
) -> std::io::Result<Vec<u32>> {
	let mut uids: Vec<Option<u32>> = ids
		.iter()
		.map(|id| read_message(root, account_dir, *id))
		.collect();
	if uids.iter().all(Option::is_some) {
		return Ok(uids.into_iter().flatten().collect());
	}
	// At least one message has no UID: the assignment is serialised with the
	// other scans of this mailbox, so two of them never hand out the same
	// UID.
	let _guard = match lock(root, account_dir) {
		Ok(file) => Some(file),
		// Another scan still holds it: nothing is assigned.
		Err(error) if crate::storage::lock::is_busy(&error) => return Err(error),
		Err(error) => {
			// The lock cannot be taken: the assignment goes on without it,
			// as it did before, and two scans of this mailbox can race.
			tracing::warn!(
				%error,
				mailbox = %crate::log_id::path(account_dir),
				"could not take the mailbox UID lock; assigning UIDs without it"
			);
			None
		}
	};
	// The counter is written after the sidecars, and a write that failed or
	// a process that died in between leaves it behind them: a UID that is
	// already in a sidecar is never handed out again, so the counter starts
	// from the largest one these messages hold.
	let held = ids
		.iter()
		.filter_map(|id| read_message(root, account_dir, *id))
		.max()
		.unwrap_or(0);
	let mut counter = read_counter(root, account_dir).max(held);
	let mut assigned = false;
	for (id, uid) in ids.iter().zip(uids.iter_mut()) {
		if uid.is_some() {
			continue;
		}
		if let Some(existing) = read_message(root, account_dir, *id) {
			*uid = Some(existing);
			continue;
		}
		counter += 1;
		write_message(root, account_dir, *id, counter, Durability::Deferred)?;
		*uid = Some(counter);
		assigned = true;
	}
	if assigned {
		// The flush of the whole filesystem blocks the thread that calls it,
		// so it hands the runtime worker over.
		crate::util::blocking::may_block(|| -> std::io::Result<()> {
			rooted_write::sync_deferred(root, account_dir)?;
			write_counter(root, account_dir, counter)
		})?;
	}
	Ok(uids.into_iter().flatten().collect())
}

/// Take the mailbox's UID lock: an exclusive advisory lock on `.uid_lock`,
/// released when the returned file is dropped.
fn lock(root: &Path, account_dir: &Path) -> std::io::Result<std::fs::File> {
	let path = state_file(account_dir, StateFile::UidLock)?;
	let file = rooted_write::open_lock(root, &path)?;
	crate::storage::lock::lock_open(&file, &path, false)?;
	Ok(file)
}

#[cfg(test)]
mod tests;
