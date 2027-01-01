//! Giving what a start or a rollback as root made in the account folders the
//! owner of the folder around it. The server user can write in that tree while
//! it is walked, so every entry is opened inside its open parent without
//! following a link, and the owner is changed on what was opened.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io;
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::storage::owner::fchown;
use crate::util::dir_fd::{listing_path, open_dir, open_dir_at, open_file_at, open_path_at};

type Give<'a> = dyn FnMut(&File) -> io::Result<()> + 'a;

/// Give `name` in `dir` the owner of `like` when they differ, with everything
/// below it when it is a directory. The last `levels` components of `dir` are
/// not followed when one is a link. A link and a file with a second name are
/// left as they are.
pub(super) fn hand_over(
	dir: &Path,
	levels: usize,
	name: &OsStr,
	like: &fs::Metadata,
) -> io::Result<()> {
	let (uid, gid) = (like.uid(), like.gid());
	let mut left = 0;
	walk(
		&open_below(dir, levels)?,
		name,
		uid,
		&mut |file| fchown(file.as_fd(), uid, gid),
		&mut left,
	)?;
	if left > 0 {
		tracing::warn!(
			files = left,
			"files with a second name keep their owner; the server may not be able to change them"
		);
	}
	Ok(())
}

/// [`hand_over`] for `name` alone, without what is below it.
pub(super) fn hand_one(
	dir: &Path,
	levels: usize,
	name: &OsStr,
	like: &fs::Metadata,
) -> io::Result<()> {
	let (uid, gid) = (like.uid(), like.gid());
	give_one(
		&open_below(dir, levels)?,
		name,
		uid,
		&mut |file| fchown(file.as_fd(), uid, gid),
		&mut 0,
	)?;
	Ok(())
}

/// Open `dir` one component at a time over its last `levels`.
fn open_below(dir: &Path, levels: usize) -> io::Result<File> {
	let anchor = dir
		.ancestors()
		.nth(levels)
		.ok_or_else(|| io::Error::other("the path is too short"))?;
	let rest = dir.strip_prefix(anchor).map_err(io::Error::other)?;
	let anchor = match anchor.as_os_str().is_empty() {
		true => Path::new("."),
		false => anchor,
	};
	let mut at = File::from(open_dir(anchor)?);
	for part in rest.components() {
		at = File::from(open_dir_at(at.as_fd(), part.as_os_str())?);
	}
	Ok(at)
}

/// Call `give` on `name` in `parent`, and on what is below it, for each entry
/// whose owner is not `uid`. `left` counts the files that keep another owner
/// because they have a second name.
fn walk(
	parent: &File,
	name: &OsStr,
	uid: u32,
	give: &mut Give<'_>,
	left: &mut usize,
) -> io::Result<()> {
	if let Some(dir) = give_one(parent, name, uid, give, left)? {
		for entry in fs::read_dir(listing_path(dir.as_fd()))? {
			walk(&dir, &entry?.file_name(), uid, give, left)?;
		}
	}
	Ok(())
}

/// [`walk`] for one entry, returned open when it is a directory. An entry that
/// is gone since it was listed is passed over.
fn give_one(
	parent: &File,
	name: &OsStr,
	uid: u32,
	give: &mut Give<'_>,
	left: &mut usize,
) -> io::Result<Option<File>> {
	let seen = match open_path_at(parent.as_fd(), name) {
		Ok(found) => File::from(found).metadata()?,
		Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
		Err(error) => return Err(error),
	};
	if seen.is_dir() {
		let dir = opened_dir(parent, name, &seen)?;
		if seen.uid() != uid {
			give(&dir)?;
		}
		return Ok(Some(dir));
	}
	if seen.is_file() && seen.uid() != uid {
		if seen.nlink() == 1 {
			give(&opened(parent, name, &seen)?)?;
		} else {
			*left += 1;
		}
	}
	Ok(None)
}

/// Open the file `name`, refused unless it is still the one `seen` describes.
fn opened(parent: &File, name: &OsStr, seen: &fs::Metadata) -> io::Result<File> {
	let file = open_file_at(parent.as_fd(), name)?;
	let now = file.metadata()?;
	if !now.is_file() || now.nlink() != 1 || !same(&now, seen) {
		return Err(changed());
	}
	Ok(file)
}

/// [`opened`] for a directory.
fn opened_dir(parent: &File, name: &OsStr, seen: &fs::Metadata) -> io::Result<File> {
	let dir = File::from(open_dir_at(parent.as_fd(), name)?);
	if !same(&dir.metadata()?, seen) {
		return Err(changed());
	}
	Ok(dir)
}

fn same(now: &fs::Metadata, seen: &fs::Metadata) -> bool {
	(now.dev(), now.ino()) == (seen.dev(), seen.ino())
}

fn changed() -> io::Error {
	io::Error::other("an entry changed while its owner was being set")
}

#[cfg(test)]
#[path = "handover_tests.rs"]
mod tests;
