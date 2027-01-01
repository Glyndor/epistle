//! Staging files left in mailboxes. A message is written to a `tmp` directory
//! beside `new` and renamed into `new` once it is complete, so a staging file
//! that has sat for a long time was cut short by a crash.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// How old a staging file must be before it is taken for a leftover. A
/// process holding the store shared, such as an offline command, may still
/// be filling a newer one.
pub(super) const MIN_AGE: Duration = Duration::from_secs(3_600);

/// Remove the staging files of every mailbox under `data_dir` that are at
/// least `MIN_AGE` old: the regular files directly in an account's `tmp`
/// directory and in the `tmp` directory of each of its folders. Returns how
/// many were removed. Only real directories are read, never a link, and
/// nothing else is touched.
pub fn sweep(data_dir: &Path) -> std::io::Result<u64> {
	let now = SystemTime::now();
	let mut removed = 0;
	let accounts = data_dir.join("accounts");
	let folders = if is_real_dir(&accounts)? {
		crate::util::path_component::account_folders(data_dir, &accounts)?
	} else {
		Vec::new()
	};
	for (_, account) in folders {
		removed += remove_files(&account.join("tmp"), now)?;
		for folder in subdirectories(&account.join("folders"))? {
			removed += remove_files(&folder.join("tmp"), now)?;
		}
	}
	Ok(removed)
}

/// Whether `path` is a directory itself, not a link to one. A missing path is
/// not.
fn is_real_dir(path: &Path) -> std::io::Result<bool> {
	match std::fs::symlink_metadata(path) {
		Ok(meta) => Ok(meta.is_dir()),
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
		Err(error) => Err(error),
	}
}

/// The directories directly in `dir`, when `dir` is a real directory.
fn subdirectories(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
	let mut found = Vec::new();
	if !is_real_dir(dir)? {
		return Ok(found);
	}
	for entry in std::fs::read_dir(dir)? {
		let entry = entry?;
		if entry.file_type()?.is_dir() {
			found.push(entry.path());
		}
	}
	Ok(found)
}

/// Remove the regular files directly in `dir` that are at least [`MIN_AGE`]
/// old at `now`, when `dir` is a real directory. Returns how many were removed.
fn remove_files(dir: &Path, now: SystemTime) -> std::io::Result<u64> {
	let mut removed = 0;
	if !is_real_dir(dir)? {
		return Ok(removed);
	}
	for entry in std::fs::read_dir(dir)? {
		let entry = entry?;
		let meta = entry.metadata()?;
		let old = now
			.duration_since(meta.modified()?)
			.is_ok_and(|age| age >= MIN_AGE);
		if meta.is_file() && old {
			std::fs::remove_file(entry.path())?;
			removed += 1;
		}
	}
	Ok(removed)
}
