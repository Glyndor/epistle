//! Reading and writing the journal in its own directory. The directory is
//! entered only by the user that runs the move, which is root, and every
//! step refuses a link, so the service account can neither read a journal
//! nor put a link where one is written.

use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

use super::FILE;

/// The name the journal is written under before it is renamed into place.
const PARTIAL: &str = "journal.partial";

/// The largest journal that is read: a move names two tables and a few units
/// and containers, so anything longer is not one this program wrote.
const LIMIT: u64 = 64 * 1024;

/// The user that runs the move, the only one allowed to own the directory.
fn euid() -> u32 {
	// SAFETY: geteuid takes no arguments and cannot fail.
	unsafe { libc::geteuid() }
}

/// Whether `dir` is a directory only the running user can enter: not a link,
/// owned by that user, with no permission bit for anyone else. A missing
/// directory is made that way when `create` is set, and is `false` otherwise.
fn check_dir(dir: &Path, create: bool) -> Result<bool, String> {
	let meta = match std::fs::symlink_metadata(dir) {
		Ok(meta) => meta,
		Err(error) if error.kind() == io::ErrorKind::NotFound && create => {
			DirBuilder::new()
				.mode(0o700)
				.create(dir)
				.map_err(|error| format!("cannot create {}: {error}", dir.display()))?;
			std::fs::symlink_metadata(dir)
				.map_err(|error| format!("cannot inspect {}: {error}", dir.display()))?
		}
		Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
		Err(error) => return Err(format!("cannot inspect {}: {error}", dir.display())),
	};
	if meta.file_type().is_symlink()
		|| !meta.is_dir()
		|| meta.uid() != euid()
		|| meta.mode() & 0o077 != 0
	{
		return Err(format!(
			"{} must be a directory of the user that runs the move, with mode 0700, and not a link",
			dir.display()
		));
	}
	Ok(true)
}

/// Syncs the directory that holds `dir`, so the name a new `dir` was given is
/// on disk before a journal is written in it.
fn sync_parent(dir: &Path) -> Result<(), String> {
	let parent = match dir.parent() {
		Some(parent) if parent.as_os_str().is_empty() => Path::new("."),
		Some(parent) => parent,
		None => return Ok(()),
	};
	File::open(parent)
		.and_then(|folder| folder.sync_all())
		.map_err(|error| format!("cannot sync {}: {error}", parent.display()))?;
	#[cfg(test)]
	SYNCED_PARENTS.with(|log| log.borrow_mut().push(parent.to_path_buf()));
	Ok(())
}

#[cfg(test)]
thread_local! {
	/// The parents [`sync_parent`] synced on this thread, in order.
	pub(super) static SYNCED_PARENTS: std::cell::RefCell<Vec<std::path::PathBuf>> =
		const { std::cell::RefCell::new(Vec::new()) };
}

/// The journal text in `dir`, or `None` when there is none.
pub(crate) fn read(dir: &Path) -> Result<Option<String>, String> {
	if !check_dir(dir, false)? {
		return Ok(None);
	}
	let path = dir.join(FILE);
	let file = match OpenOptions::new()
		.read(true)
		.custom_flags(libc::O_NOFOLLOW)
		.open(&path)
	{
		Ok(file) => file,
		Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
		Err(error) => {
			return Err(format!(
				"cannot open the move journal {}: {error}",
				path.display()
			));
		}
	};
	let meta = file
		.metadata()
		.map_err(|error| format!("cannot inspect {}: {error}", path.display()))?;
	if !meta.is_file() || meta.uid() != euid() {
		return Err(format!(
			"the move journal {} is not a regular file of the user that runs the move",
			path.display()
		));
	}
	let mut text = String::new();
	file.take(LIMIT + 1)
		.read_to_string(&mut text)
		.map_err(|error| format!("cannot read {}: {error}", path.display()))?;
	if text.len() as u64 > LIMIT {
		return Err(format!("the move journal {} is too long", path.display()));
	}
	Ok(Some(text))
}

/// Write `text` as the journal in `dir`, or remove the journal with `None`.
/// Before a journal is written, the parent of `dir` is synced, so the name of a
/// directory that this call or an earlier one created survives a power loss.
/// The parent is synced on every write, not only when the directory is
/// created, so a sync that failed on an earlier write is tried again. The text
/// goes to a new file, which is synced and renamed over the old journal, and
/// the directory is synced after the rename. When this returns with `Some`, the
/// new journal's contents and name are on disk. A crash before the rename
/// leaves the old journal, or none.
pub(crate) fn write(dir: &Path, text: Option<&str>) -> Result<(), String> {
	let path = dir.join(FILE);
	match text {
		Some(text) => {
			check_dir(dir, true)?;
			sync_parent(dir)?;
			write_new(dir, text).map_err(|error| {
				format!("cannot write the move journal {}: {error}", path.display())
			})
		}
		None => {
			if !check_dir(dir, false)? {
				return Ok(());
			}
			match std::fs::remove_file(&path) {
				Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
				other => other.map_err(|error| {
					format!("cannot remove the move journal {}: {error}", path.display())
				}),
			}
		}
	}
}

/// Create the temporary file as a new file, so a link left at its name is
/// refused, not followed; a temporary left by a write that was cut is removed
/// first, which removes a link itself and never its target.
fn write_new(dir: &Path, text: &str) -> io::Result<()> {
	let partial = dir.join(PARTIAL);
	match std::fs::remove_file(&partial) {
		Err(error) if error.kind() == io::ErrorKind::NotFound => {}
		other => other?,
	}
	let mut file = OpenOptions::new()
		.write(true)
		.create_new(true)
		.mode(0o600)
		.open(&partial)?;
	file.write_all(text.as_bytes())?;
	file.sync_all()?;
	std::fs::rename(&partial, dir.join(FILE))?;
	File::open(dir)?.sync_all()
}
