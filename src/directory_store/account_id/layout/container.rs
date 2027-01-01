//! The directory the account folders move into.

use std::fs;
use std::io::{self, ErrorKind};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use super::{handover, sync};
use crate::util::path_component::{BY_ID, CONTAINER_MARK, is_container};

/// A directory as the file system resolves it.
pub(super) struct Identity {
	pub(super) path: PathBuf,
	pub(super) device: u64,
	pub(super) inode: u64,
}

impl Identity {
	pub(super) fn of(path: &Path) -> io::Result<Self> {
		let meta = fs::metadata(path)?;
		Ok(Self {
			path: fs::canonicalize(path)?,
			device: meta.dev(),
			inode: meta.ino(),
		})
	}
}

/// Whether two identities are of one directory. A file system that ignores
/// case resolves two spellings to one device and inode.
pub(super) fn same_directory(one: &Identity, other: &Identity) -> bool {
	one.path == other.path || (one.device, one.inode) == (other.device, other.inode)
}

/// Whether `dir` is the folder of an account of `accounts` too, listed there
/// under another spelling or reached through a link.
fn is_account_folder(accounts: &Path, dir: &Path) -> io::Result<bool> {
	let container = Identity::of(dir)?;
	for entry in fs::read_dir(accounts)? {
		let entry = entry?;
		if entry.file_name() == BY_ID {
			continue;
		}
		match fs::metadata(entry.path()) {
			Ok(meta) if meta.is_dir() => {
				if same_directory(&container, &Identity::of(&entry.path())?) {
					return Ok(true);
				}
			}
			Ok(_) => {}
			// A link that leads nowhere reaches no directory.
			Err(error) if error.kind() == ErrorKind::NotFound => {}
			Err(error) => return Err(error),
		}
	}
	Ok(false)
}

/// Make `accounts/by-id` the directory of the moved folders, and say whether it
/// is. A directory of that name that holds anything without the mark is the
/// data of an account and is left alone.
pub(super) fn prepare_container(accounts: &Path) -> io::Result<bool> {
	if is_container(accounts, BY_ID) {
		return Ok(true);
	}
	let dir = accounts.join(BY_ID);
	let like = fs::metadata(accounts)?;
	match fs::symlink_metadata(&dir) {
		Err(error) if error.kind() == ErrorKind::NotFound => {
			fs::create_dir(&dir)?;
		}
		Err(error) => return Err(error),
		Ok(meta)
			if meta.is_dir()
				&& fs::read_dir(&dir)?.next().is_none()
				&& !is_account_folder(accounts, &dir)? => {}
		Ok(_) => return Ok(false),
	}
	fs::set_permissions(&dir, like.permissions())?;
	handover::hand_one(accounts, 1, BY_ID.as_ref(), &like)?;
	let mark = dir.join(CONTAINER_MARK);
	crate::storage::write_secret(&mark, b"")?;
	handover::hand_one(&dir, 2, CONTAINER_MARK.as_ref(), &like)?;
	sync(accounts)?;
	Ok(true)
}
