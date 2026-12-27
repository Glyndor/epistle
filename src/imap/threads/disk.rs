//! The message files of an account: every mailbox and the archive, and the
//! marks of their directories, which tell whether a file was added since they
//! were last listed.

use std::collections::HashMap;
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use uuid::Uuid;

use crate::storage::MessageCrypto;
use crate::util::fs_walk::{rooted, rooted_write};
use crate::util::path_component::{AccountRoot, FixedDir};

pub(super) struct Stored {
	pub(super) messages: HashMap<Uuid, PathBuf>,
	/// The first directory that could not be listed, so the list may lack
	/// messages that exist.
	pub(super) failed: Option<io::Error>,
}

/// How long a directory has to be left alone before its mark is relied on.
/// A file system stamps changes in steps, so a file added in the same step as
/// the last change would leave the mark as it was.
const SETTLE: Duration = Duration::from_secs(2);

/// The directories that hold message files, and the first failure to tell
/// which they are.
fn directories(root: &AccountRoot) -> (Vec<PathBuf>, Option<io::Error>) {
	let mut failed = None;
	let mut directories = Vec::new();
	for fixed in [FixedDir::New, FixedDir::Archive] {
		match root.child(fixed) {
			Ok(directory) => directories.push(directory),
			Err(error) => failed = Some(error),
		}
	}
	let folders = root
		.child(FixedDir::Folders)
		.and_then(|folders| rooted::read_dir(root.data_dir(), folders));
	match folders {
		Ok(entries) => {
			for entry in entries {
				match entry {
					Ok(entry) if entry.path().is_dir() => {
						directories.push(entry.path().join("new"));
					}
					Ok(_) => {}
					Err(error) => {
						failed.get_or_insert(error);
					}
				}
			}
		}
		Err(error) if error.kind() == io::ErrorKind::NotFound => {}
		Err(error) => failed = Some(error),
	}
	(directories, failed)
}

/// What the message directories looked like at one moment: each one, and the
/// directory of the folders, with its identity and times of change. `None`
/// for one that does not exist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Marks(Vec<(PathBuf, Option<[i64; 5]>)>);

impl Marks {
	/// The directories marked.
	pub(super) fn len(&self) -> usize {
		self.0.len()
	}
}

/// The marks of the message directories, taken without listing a message.
/// `None` when they cannot tell: one cannot be read, or changed too recently
/// for a further change to be sure to show.
pub(super) fn marks(root: &AccountRoot) -> Option<Marks> {
	let started = SystemTime::now();
	let (mut directories, failed) = directories(root);
	if failed.is_some() {
		return None;
	}
	directories.push(root.child(FixedDir::Folders).ok()?);
	directories.sort();
	let mut marks = Vec::with_capacity(directories.len());
	for directory in directories {
		let mark = match rooted_write::metadata(root.data_dir(), &directory) {
			Ok(found) => {
				let changed = found.modified().ok()?;
				if started.duration_since(changed).ok()? < SETTLE {
					return None;
				}
				Some([
					found.ino() as i64,
					found.mtime(),
					found.mtime_nsec(),
					found.ctime(),
					found.ctime_nsec(),
				])
			}
			Err(error) if error.kind() == io::ErrorKind::NotFound => None,
			Err(_) => return None,
		};
		marks.push((directory, mark));
	}
	Some(Marks(marks))
}

pub(super) fn walk(root: &AccountRoot) -> Stored {
	#[cfg(test)]
	counts::listed();
	let (directories, failed) = directories(root);
	let mut stored = Stored {
		messages: HashMap::new(),
		failed,
	};
	for directory in directories {
		let entries = match rooted::read_dir(root.data_dir(), &directory) {
			Ok(entries) => entries,
			Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
			Err(error) => {
				stored.failed.get_or_insert(error);
				continue;
			}
		};
		for entry in entries {
			match entry {
				Ok(entry) => {
					let id = entry
						.file_name()
						.to_str()
						.and_then(|name| name.strip_suffix(".eml"))
						.and_then(|name| Uuid::parse_str(name).ok());
					if let Some(id) = id {
						stored.messages.insert(id, entry.path());
					}
				}
				Err(error) => {
					stored.failed.get_or_insert(error);
				}
			}
		}
	}
	stored
}

/// The plaintext of the message at `path`.
pub(super) fn read(data_dir: &Path, path: &Path, crypto: &MessageCrypto) -> io::Result<Vec<u8>> {
	#[cfg(test)]
	counts::read();
	let mut stored = Vec::new();
	rooted_write::open_read(data_dir, path)?.read_to_end(&mut stored)?;
	crypto.decode(&stored)
}

/// What this thread has listed and read, and whether it held the thread lock
/// while listing.
#[cfg(test)]
pub(super) mod counts {
	use std::cell::Cell;

	thread_local! {
		static LISTINGS: Cell<usize> = const { Cell::new(0) };
		static LOCKED_LISTINGS: Cell<usize> = const { Cell::new(0) };
		static READS: Cell<usize> = const { Cell::new(0) };
		static HELD: Cell<bool> = const { Cell::new(false) };
	}

	/// Marks the thread lock as held until dropped.
	pub(in super::super) struct Held;

	impl Drop for Held {
		fn drop(&mut self) {
			HELD.set(false);
		}
	}

	pub(in super::super) fn held() -> Held {
		HELD.set(true);
		Held
	}

	pub(super) fn listed() {
		LISTINGS.set(LISTINGS.get() + 1);
		if HELD.get() {
			LOCKED_LISTINGS.set(LOCKED_LISTINGS.get() + 1);
		}
	}

	pub(super) fn read() {
		READS.set(READS.get() + 1);
	}

	pub(in super::super) fn reset() {
		LISTINGS.set(0);
		LOCKED_LISTINGS.set(0);
		READS.set(0);
	}

	pub(in super::super) fn listings() -> usize {
		LISTINGS.get()
	}

	pub(in super::super) fn locked_listings() -> usize {
		LOCKED_LISTINGS.get()
	}

	pub(in super::super) fn reads() -> usize {
		READS.get()
	}
}
