//! The sibling locks of the writes under way. A write holds the lock of its
//! blob from its intent until it is settled or discarded, so that any process
//! can tell the write is under way. The holder unlinks the lock file while it
//! still holds it. A lock a crash left behind is unlinked by a listing that
//! finds it free.

use std::path::{Path, PathBuf};

use uuid::Uuid;

use crate::storage::lock::FileLock;

const PREFIX: &str = ".upload-";
const SUFFIX: &str = ".lock";

/// The sibling lock of the write of blob `id`.
pub(super) fn path(dir: &Path, id: Uuid) -> PathBuf {
	dir.join(format!("{PREFIX}{id}{SUFFIX}"))
}

/// Whether the write of blob `id` is under way in another process: its lock is
/// held. A lock that can be taken is released at once. Without a lock file no
/// intent of it was recorded, so nothing is held for it.
pub(super) fn held_elsewhere(dir: &Path, id: Uuid) -> std::io::Result<bool> {
	let path = path(dir, id);
	if !path.exists() {
		return Ok(false);
	}
	Ok(FileLock::try_acquire(&path)?.is_none())
}

/// Unlink the lock of the write of blob `id` while `lock` holds it, then let
/// it go. A process that opened the file before the unlink finds it replaced
/// when it locks it, and locks the path again.
pub(super) fn unlink(lock: FileLock, dir: &Path, id: Uuid) {
	remove(&path(dir, id));
	drop(lock);
}

/// Unlink the upload locks of `dir` that nobody holds. A lock that can be taken
/// is one a crash left; a held one is kept.
pub(super) fn sweep(dir: &Path) {
	let Ok(entries) = std::fs::read_dir(dir) else {
		return;
	};
	for entry in entries.flatten() {
		let name = entry.file_name();
		let Some(name) = name.to_str() else {
			continue;
		};
		if !(name.starts_with(PREFIX) && name.ends_with(SUFFIX)) {
			continue;
		}
		let path = entry.path();
		if let Ok(Some(lock)) = FileLock::try_acquire(&path) {
			remove(&path);
			drop(lock);
		}
	}
}

fn remove(path: &Path) {
	match std::fs::remove_file(path) {
		Ok(()) => {}
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
		Err(error) => tracing::warn!(%error, "cannot remove an upload lock"),
	}
}
