//! Per-message flag sidecar: read, write, and equality on the `Vec<Flag>`
//! stored at `<id>.flags` (RFC 9051 §2.3.2 as a JSON array of canonical
//! tokens).
//!
//! The two helpers are used by the mailbox snapshot open/scan path (to load
//! each message's flag set on the slow path) and by the snapshot STORE
//! path (to persist a no-op-skipping flag change). The equality test
//! catches the common "re-mark \Seen" pattern that would otherwise re-write
//! the sidecar and bump the mod-sequence.
//!
//! A sidecar is synced before its name moves to `<id>.flags`, so a power cut
//! cannot leave an empty one under that name. A command that names more
//! than [`crate::imap::snapshot::FLAG_SYNC_EACH_MAX`] messages stages all of
//! them first and syncs the mailbox once.

use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use uuid::Uuid;

use crate::imap::mailbox::Flag;
#[cfg(target_os = "linux")]
use crate::util::fs_walk::rooted_write;
use crate::util::path_component::{MessageExt, message_file, message_tmp_file};

#[cfg(test)]
thread_local! {
	/// Test hook: makes the sync of a staged sidecar fail, as a disk that
	/// refuses to sync would.
	pub(super) static FAIL_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(all(test, target_os = "linux"))]
thread_local! {
	/// Test hook: counts the `syncfs` calls made by this thread.
	pub(super) static SYNCFS_CALLS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// The most messages whose unreadable sidecar is remembered. Past this the
/// smallest id is forgotten, and that message is logged again if it is read.
const REPORTED_MAX: usize = 4096;

/// The messages whose sidecar was reported as unreadable, so that each one is
/// logged once.
static REPORTED: Mutex<BTreeSet<Uuid>> = Mutex::new(BTreeSet::new());

/// How old a staged sidecar must be before it is taken for the leftover of a
/// command that stopped before it renamed the sidecar.
const STAGED_STALE_AFTER: Duration = Duration::from_secs(3600);

/// Read the `.flags` sidecar for `id` and decode it as a JSON array. A
/// missing or unparseable file is treated as no flags set; a present but
/// malformed sidecar is also treated as empty rather than crashing the
/// snapshot open.
pub(super) fn read_flags(root: &Path, account_dir: &Path, id: Uuid) -> Vec<Flag> {
	read_flags_checked(root, account_dir, id).unwrap_or_default()
}

/// [`read_flags`] for a read that is followed by a write of the flags. A
/// sidecar that exists but cannot be read is an error, so the write does not
/// replace the flags another session stored in it with an empty set. A
/// sidecar that holds no valid flags, empty or cut, is read as no flags, and
/// the message stays in the mailbox; that is logged the first time it is read.
pub(super) fn read_flags_checked(
	root: &Path,
	account_dir: &Path,
	id: Uuid,
) -> std::io::Result<Vec<Flag>> {
	let path = message_file(account_dir, id, MessageExt::Flags)?;
	match crate::util::fs_walk::rooted::read(root, path) {
		Ok(bytes) => match serde_json::from_slice(&bytes) {
			Ok(flags) => Ok(flags),
			Err(error) => {
				report_unreadable(id, &error);
				Ok(Vec::new())
			}
		},
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
		Err(error) => Err(error),
	}
}

/// Record that the sidecar of `id` was reported as unreadable, and return
/// whether this is the first time.
fn first_report(id: Uuid) -> bool {
	let mut reported = REPORTED
		.lock()
		.unwrap_or_else(|poisoned| poisoned.into_inner());
	if reported.len() >= REPORTED_MAX && !reported.contains(&id) {
		let _ = reported.pop_first();
	}
	reported.insert(id)
}

/// Log that the sidecar of `id` cannot be decoded, once for each message.
fn report_unreadable(id: Uuid, error: &serde_json::Error) {
	if first_report(id) {
		tracing::warn!(
			%id,
			%error,
			"a flags sidecar cannot be read; its message is read with no flags"
		);
	}
}

/// A flags sidecar written under a staging name, and not yet renamed to its
/// final `<id>.flags` name.
#[derive(Debug)]
pub(super) struct StagedFlags {
	staged: PathBuf,
	path: PathBuf,
}

/// Write `flags` as a JSON array to a staging file of `account_dir`. The
/// content is not synced: [`write_flags`] syncs it before the rename, and a
/// batch is synced by [`commit_staged`].
pub(super) fn stage_flags(
	account_dir: &Path,
	id: Uuid,
	flags: &[Flag],
) -> std::io::Result<StagedFlags> {
	let bytes = serde_json::to_vec(flags).map_err(std::io::Error::other)?;
	let staged = message_tmp_file(account_dir, id, MessageExt::Flags)?;
	let path = message_file(account_dir, id, MessageExt::Flags)?;
	let mut file = File::create_new(&staged)?;
	let written = file.write_all(&bytes);
	drop(file);
	if let Err(error) = written {
		let _ = std::fs::remove_file(&staged);
		return Err(error);
	}
	Ok(StagedFlags { staged, path })
}

/// Sync the content of a staged sidecar, before its name is moved.
fn sync_staged(staged: &StagedFlags) -> std::io::Result<()> {
	#[cfg(test)]
	{
		if FAIL_SYNC.with(std::cell::Cell::get) {
			return Err(std::io::Error::other("sync refused"));
		}
	}
	OpenOptions::new()
		.write(true)
		.open(&staged.staged)?
		.sync_all()
}

/// Write `flags` as a JSON array to a `<id>.flags` sidecar, atomically: the
/// content is synced under a staging name, renamed into place, and the
/// directory is synced after the rename so the new name is durable too.
pub(super) fn write_flags(account_dir: &Path, id: Uuid, flags: &[Flag]) -> std::io::Result<()> {
	let staged = stage_flags(account_dir, id, flags)?;
	let moved = sync_staged(&staged)
		.and_then(|()| std::fs::rename(&staged.staged, &staged.path))
		.and_then(|()| std::fs::File::open(account_dir).and_then(|dir| dir.sync_all()));
	if moved.is_err() {
		let _ = std::fs::remove_file(&staged.staged);
	}
	moved
}

/// Make the staged sidecars of one command durable, then move each into its
/// place, then sync the mailbox directory again so the new names are durable.
/// On Linux the directory is synced before the moves with `syncfs`; elsewhere
/// each staged file is synced before it moves. When a step fails, the staging
/// names that are still there are removed.
pub(super) fn commit_staged(
	root: &Path,
	account_dir: &Path,
	staged: &[StagedFlags],
) -> std::io::Result<()> {
	let moved = sync_directory(root, account_dir, staged)
		.and_then(|()| {
			staged
				.iter()
				.try_for_each(|item| std::fs::rename(&item.staged, &item.path))
		})
		.and_then(|()| rooted_write::sync_deferred(root, account_dir));
	if moved.is_err() {
		for item in staged {
			let _ = std::fs::remove_file(&item.staged);
		}
	}
	moved
}

/// Sync every staged sidecar of the mailbox directory with one `syncfs`.
#[cfg(target_os = "linux")]
fn sync_directory(root: &Path, account_dir: &Path, _staged: &[StagedFlags]) -> std::io::Result<()> {
	#[cfg(test)]
	{
		SYNCFS_CALLS.with(|calls| calls.set(calls.get() + 1));
	}
	rooted_write::syncfs_dir(root, account_dir)
}

/// Sync each staged sidecar, as there is no `syncfs` to sync the directory.
#[cfg(not(target_os = "linux"))]
fn sync_directory(
	_root: &Path,
	_account_dir: &Path,
	staged: &[StagedFlags],
) -> std::io::Result<()> {
	staged.iter().try_for_each(sync_staged)
}

/// Remove the staged sidecars that a command left in `account_dir` when it
/// stopped before renaming them. Only a staging name older than
/// [`STAGED_STALE_AFTER`] is removed, so a write still in progress is kept.
pub(super) fn remove_stale_staged(root: &Path, account_dir: &Path) {
	let Ok(entries) = crate::util::fs_walk::rooted::read_dir(root, account_dir) else {
		return;
	};
	let now = SystemTime::now();
	for entry in entries.flatten() {
		let file_name = entry.file_name();
		let name = file_name.to_string_lossy();
		if !(name.contains(".flags.") && name.ends_with(".tmp")) {
			continue;
		}
		let stale = entry
			.metadata()
			.and_then(|metadata| metadata.modified())
			.ok()
			.and_then(|modified| now.duration_since(modified).ok())
			.is_some_and(|age| age > STAGED_STALE_AFTER);
		if stale {
			let _ = crate::util::fs_walk::rooted_write::remove_file(root, &entry.path());
		}
	}
}

/// Whether two flag lists denote the same flag set, independent of order or
/// duplicates. Used to detect a no-op STORE and avoid a redundant disk write.
/// Keyword comparison is case-insensitive (RFC 9051 §2.3.2 atoms).
pub(super) fn flags_equal(current: &[Flag], next: &[Flag]) -> bool {
	current
		.iter()
		.all(|flag| contains_keyword_aware(next, flag))
		&& next
			.iter()
			.all(|flag| contains_keyword_aware(current, flag))
}

/// Membership check that compares keywords case-insensitively. The
/// derived `PartialEq` on `Flag` compares `Keyword` strings structurally,
/// which would let `$Junk` and `$junk` coexist in a set; the IMAP
/// matching rule says they should be treated as the same.
fn contains_keyword_aware(set: &[Flag], flag: &Flag) -> bool {
	let needle = crate::imap::mailbox::flag_key(flag);
	set.iter()
		.any(|existing| crate::imap::mailbox::flag_key(existing) == needle)
}

#[cfg(test)]
mod tests;
