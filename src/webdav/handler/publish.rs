//! Making a stored resource appear whole. A body is written to a staging
//! file in the destination's directory and then renamed onto its name, so a
//! `GET` or a `REPORT` that opens the name sees either the old file or the
//! complete new one, never a part of it. Staging files carry a reserved
//! suffix (see [`super::super::sync::is_internal`]), so listings skip them
//! and no request can name one.

use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use tokio::fs::{File, OpenOptions};
use tokio::io::AsyncWriteExt;

use super::super::sync;
use crate::util::path_component::served_folders;
use crate::util::path_containment::contained;

/// How old a staging file must be before the sweep removes it. A write can
/// stall on a slow client for a long time, so the age alone is no sign that a
/// file is abandoned: a file this process holds open is never removed (see
/// [`IN_PROGRESS`]).
const STAGING_TTL: Duration = Duration::from_secs(24 * 3600);

/// The staging files this process holds open: registered when the write that
/// holds one is started, and cleared when it is published or dropped.
static IN_PROGRESS: std::sync::LazyLock<std::sync::Mutex<std::collections::HashSet<PathBuf>>> =
	std::sync::LazyLock::new(Default::default);

pub(super) fn set_in_progress(path: &Path, held: bool) {
	let mut open = IN_PROGRESS
		.lock()
		.unwrap_or_else(|error| error.into_inner());
	if held {
		open.insert(path.to_path_buf());
	} else {
		open.remove(path);
	}
}

/// Whether a write of this process holds the staging file `path` open.
pub(super) fn in_progress(path: &Path) -> bool {
	IN_PROGRESS
		.lock()
		.unwrap_or_else(|error| error.into_inner())
		.contains(path)
}

/// Remove the staging files that an earlier run left in the DAV trees under
/// `data_dir`: those older than `STAGING_TTL`. Symlinks are not followed, except the
/// one the name of a moved account is to its own folder.
pub fn sweep_staging(data_dir: &Path) {
	let Ok(accounts) = contained(data_dir, &data_dir.join("accounts"))
		.and_then(|accounts| served_folders(data_dir, &accounts))
	else {
		return;
	};
	let cutoff = SystemTime::now().checked_sub(STAGING_TTL);
	for (_, folder) in accounts {
		let root = folder.join("dav");
		if !std::fs::symlink_metadata(&root).is_ok_and(|meta| meta.is_dir()) {
			continue;
		}
		let mut pending = vec![root];
		while let Some(dir) = pending.pop() {
			let Ok(entries) = std::fs::read_dir(&dir) else {
				continue;
			};
			for entry in entries.flatten() {
				let path = entry.path();
				let Ok(meta) = std::fs::symlink_metadata(&path) else {
					continue;
				};
				if meta.is_dir() {
					pending.push(path);
				} else if meta.is_file()
					&& sync::is_staging(&entry.file_name().to_string_lossy())
					&& !in_progress(&path)
					&& let (Some(cutoff), Ok(modified)) = (cutoff, meta.modified())
					&& modified < cutoff
				{
					let _ = std::fs::remove_file(&path);
				}
			}
		}
	}
}

/// A fresh staging name next to `target`.
fn staging_for(target: &Path) -> PathBuf {
	target.with_file_name(format!(".{}{}", uuid::Uuid::now_v7(), sync::STAGING_SUFFIX))
}

/// A staging file that is removed when the write holding it ends without
/// renaming it onto its name: an error, or a request dropped mid-write. The
/// removal of a dropped write runs on the blocking pool, so the drop does not
/// wait for the disk.
struct Staged {
	path: Option<PathBuf>,
}

impl Staged {
	fn new(path: &Path) -> Self {
		set_in_progress(path, true);
		Self {
			path: Some(path.to_path_buf()),
		}
	}

	/// The file was renamed onto its name, or the rename removed it already.
	fn published(&mut self) {
		if let Some(path) = self.path.take() {
			set_in_progress(&path, false);
		}
	}
}

impl Drop for Staged {
	fn drop(&mut self) {
		let Some(path) = self.path.take() else {
			return;
		};
		set_in_progress(&path, false);
		match tokio::runtime::Handle::try_current() {
			Ok(handle) => {
				drop(handle.spawn_blocking(move || {
					let _ = std::fs::remove_file(path);
				}));
			}
			Err(_) => {
				let _ = std::fs::remove_file(path);
			}
		}
	}
}

/// Create the staging file: new, and never through a link at that name. The
/// creation runs on a task of its own, so it finishes even when the caller has
/// gone. A file it creates for a caller that is no longer waiting is removed
/// there, which leaves nothing behind for a write dropped during its creation.
pub(super) async fn create_staging(staging: &Path) -> io::Result<File> {
	let (sent, received) = tokio::sync::oneshot::channel();
	let path = staging.to_path_buf();
	tokio::spawn(async move {
		let opened = OpenOptions::new()
			.write(true)
			.create_new(true)
			.custom_flags(libc::O_NOFOLLOW)
			.open(&path)
			.await;
		let created = opened.is_ok();
		if sent.send(opened).is_err() && created {
			let _ = tokio::fs::remove_file(&path).await;
		}
	});
	match received.await {
		Ok(opened) => opened,
		Err(_) => Err(io::Error::other("the staging file was not created")),
	}
}

/// Rename `staging` onto `target`, removing it when that fails.
async fn publish(staging: &Path, target: &Path) -> io::Result<()> {
	let renamed = tokio::fs::rename(staging, target).await;
	if renamed.is_err() {
		let _ = tokio::fs::remove_file(staging).await;
	}
	renamed
}

/// Store `body` as `target`, replacing any file there in one step.
pub(super) async fn write(target: &Path, body: &[u8]) -> io::Result<()> {
	let staging = staging_for(target);
	let mut staged = Staged::new(&staging);
	let mut file = create_staging(&staging).await?;
	let written = async {
		file.write_all(body).await?;
		file.flush().await
	}
	.await;
	drop(file);
	if let Err(error) = written {
		let _ = tokio::fs::remove_file(&staging).await;
		return Err(error);
	}
	let renamed = publish(&staging, target).await;
	staged.published();
	renamed
}

/// Copy the file `source` to `target`, keeping its permissions and
/// replacing any file at `target` in one step. The source is opened without
/// following a link.
pub(super) async fn copy(source: &Path, target: &Path) -> io::Result<()> {
	let mut from = OpenOptions::new()
		.read(true)
		.custom_flags(libc::O_NOFOLLOW)
		.open(source)
		.await?;
	let permissions = from.metadata().await?.permissions();
	let staging = staging_for(target);
	let mut staged = Staged::new(&staging);
	let mut to = create_staging(&staging).await?;
	let copied = async {
		tokio::io::copy(&mut from, &mut to).await?;
		to.flush().await?;
		to.set_permissions(permissions).await
	}
	.await;
	drop(to);
	if let Err(error) = copied {
		let _ = tokio::fs::remove_file(&staging).await;
		return Err(error);
	}
	let renamed = publish(&staging, target).await;
	staged.published();
	renamed
}

/// Move the file `source` onto `target` with one rename, falling back to a
/// copy and a removal when the two are on different filesystems.
pub(super) async fn relocate(source: &Path, target: &Path) -> io::Result<()> {
	match tokio::fs::rename(source, target).await {
		Err(error) if error.kind() == io::ErrorKind::CrossesDevices => {
			copy(source, target).await?;
			tokio::fs::remove_file(source).await
		}
		other => other,
	}
}
