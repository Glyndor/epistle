//! The walk, confined to a trusted root.
//!
//! Every function takes the directory the data lives under next to the path
//! it was asked to touch. The root is resolved once; the part of the path
//! below it is split into plain names. Reads and listings then walk those
//! names from directory descriptors (see [`crate::util::dir_fd`]), and
//! [`check_directories`] resolves each name against the directory already
//! checked and must still lie inside the resolved root.
//!
//! What is refused, and how it shows:
//!
//! - A `..` component, a path that is not under the root, a name that is not
//!   one plain UTF-8 name, or an entry whose resolved location is outside the
//!   root (a link leading out) fail with [`io::ErrorKind::InvalidInput`].
//! - A link inside the root, a link that points nowhere, a special file, or a
//!   file where a directory is needed is skipped with a warning and fails
//!   with [`io::ErrorKind::NotFound`], as the unrooted walk did. An entry
//!   that leads out of the root is warned about too.
//! - A missing entry, and a missing root, are [`io::ErrorKind::NotFound`] for
//!   [`read_dir`] and [`read`]; [`check_directories`] accepts a missing tail
//!   of plain names, root included, and returns it under the root as given.
//!
//! Every name below the root is one plain name, on every path: read, listed,
//! written, renamed and removed. A name is plain when it is UTF-8 and
//! [`is_single_name`] accepts it, which refuses an empty name, `.`, `..`, and a
//! name holding `/`, a backslash or NUL. `a..b` is a name, `..` is not. A name
//! that is not plain fails with `InvalidInput` on the walk and on the writes,
//! and a listing leaves it out with a warning.
//!
//! The root may be spelled raw (relative, or under a symlinked prefix) or in
//! its resolved form, and so may the path: either spelling is stripped. Paths
//! that come back from here, entries included, use the resolved spelling. The
//! root itself may be a link, for instance to another disk: it is chosen by
//! trusted code and is resolved, not refused. Everything below it is walked
//! and links are refused there.
//!
//! # What this guarantees
//!
//! [`read`], [`read_to_string`] and [`read_dir`] walk with directory
//! descriptors. The resolved root is opened once, and each name below it is
//! opened with `O_NOFOLLOW` from the descriptor of its parent, so no step is
//! resolved through a path after it was opened. A link met on the way is not
//! followed: it is refused, with `InvalidInput` when it leads out of the root
//! and with `NotFound` otherwise, as before. A read or a listing is therefore of
//! the object the walk opened, even if a component is renamed or replaced after
//! that, and never of anything outside the root.
//!
//! [`check_directories`] only returns a path, so it still resolves names with
//! paths. A component swapped for a link between that check and a later call
//! that takes its returned path is not caught by the check. The writes in
//! [`super::rooted_write`] are not path based in that way: they act on the
//! descriptor of the directory they opened, as the reads do, so a component
//! swapped after its parent was opened changes nothing. Replacing components
//! needs write access inside the data directory, which only the service account
//! has.

use std::ffi::OsStr;
use std::fs::Metadata;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::{Entries, warn_skipped};
use crate::util::dir_fd::{self, Probe};
use crate::util::path_containment::{contained_child, is_single_name};

fn escapes_root() -> io::Error {
	io::Error::new(
		io::ErrorKind::InvalidInput,
		"path is not inside its root directory",
	)
}

fn skipped_directory() -> io::Error {
	io::Error::new(io::ErrorKind::NotFound, "skipped non-directory data path")
}

fn skipped_file() -> io::Error {
	io::Error::new(io::ErrorKind::NotFound, "skipped non-regular data file")
}

pub(super) fn not_found() -> io::Error {
	io::Error::from(io::ErrorKind::NotFound)
}

/// The root resolved once (`None` when it does not exist), and the plain
/// names of `path` below it. A `.` is skipped; `..`, a prefix, a root
/// component or a name that is not plain (see [`plain_name`]) fails.
pub(super) fn split<'a>(
	root: &Path,
	path: &'a Path,
) -> io::Result<(Option<PathBuf>, Vec<&'a str>)> {
	use std::path::Component;
	let resolved = match root.canonicalize() {
		Ok(resolved) => Some(resolved),
		Err(error) if error.kind() == io::ErrorKind::NotFound => None,
		Err(error) => return Err(error),
	};
	let below = match path.strip_prefix(root) {
		Ok(below) => below,
		Err(_) => match &resolved {
			Some(resolved) => path.strip_prefix(resolved).map_err(|_| escapes_root())?,
			// A root that does not exist yet may sit behind a link, and the
			// path may already carry the resolved spelling of that prefix.
			None => path
				.strip_prefix(resolve_existing_prefix(root))
				.map_err(|_| escapes_root())?,
		},
	};
	let mut names = Vec::new();
	for component in below.components() {
		match component {
			Component::CurDir => {}
			Component::Normal(name) => names.push(plain_name(name)?),
			_ => return Err(escapes_root()),
		}
	}
	Ok((resolved, names))
}

/// `name` as one plain name: UTF-8, and accepted by [`is_single_name`]. A name
/// that is not is refused as a path outside the root is.
fn plain_name(name: &OsStr) -> io::Result<&str> {
	name.to_str()
		.filter(|name| is_single_name(name))
		.ok_or_else(escapes_root)
}

/// `root` with the part that exists resolved and the missing names kept as
/// they are: the spelling `contained` gives a directory that is not there yet.
fn resolve_existing_prefix(root: &Path) -> PathBuf {
	let mut missing = Vec::new();
	let mut existing = root;
	loop {
		if let Ok(resolved) = existing.canonicalize() {
			return missing
				.iter()
				.rev()
				.fold(resolved, |path, name| path.join(name));
		}
		match (existing.parent(), existing.file_name()) {
			(Some(parent), Some(name)) => {
				missing.push(name);
				existing = parent;
			}
			_ => return root.to_path_buf(),
		}
	}
}

/// One resolved entry below a checked directory.
struct Found {
	/// The name as joined under the checked directory.
	joined: PathBuf,
	/// Its resolved location, inside the root.
	resolved: PathBuf,
	/// Whether the name is a link.
	link: bool,
	/// The entry itself, not what a link would lead to.
	metadata: Metadata,
}

/// `name` below `parent`, which must itself be a checked, resolved directory.
///
/// `None` only when nothing exists at that name. A link that points nowhere
/// exists and is skipped, so a missing target is never taken for a missing
/// entry. The entry is resolved before anything else looks at it, and must
/// lie inside `root`.
fn entry(root: &Path, parent: &Path, name: &str) -> io::Result<Option<Found>> {
	let joined = contained_child(parent, name)?;
	let metadata = match std::fs::symlink_metadata(&joined) {
		Ok(metadata) => metadata,
		Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
		Err(error) => return Err(error),
	};
	let resolved = match joined.canonicalize() {
		Ok(resolved) => resolved,
		// The entry exists, so a failure to resolve it is a link that points
		// nowhere or loops back on itself: skipped, not an absent entry.
		Err(error) if error.kind() == io::ErrorKind::NotFound || metadata.is_symlink() => {
			warn_skipped(&joined);
			return Err(skipped_file());
		}
		Err(error) => return Err(error),
	};
	if !resolved.starts_with(root) {
		warn_skipped(&joined);
		return Err(escapes_root());
	}
	let link = metadata.file_type().is_symlink();
	Ok(Some(Found {
		joined,
		resolved,
		link,
		metadata,
	}))
}

/// Walk `names` down from `start`, requiring plain directories. Returns the
/// deepest directory that exists and how many names it consumed.
fn descend(root: &Path, start: &Path, names: &[&str]) -> io::Result<(PathBuf, usize)> {
	let mut current = start.to_path_buf();
	for (index, name) in names.iter().enumerate() {
		let Some(found) = entry(root, &current, name)? else {
			return Ok((current, index));
		};
		if found.link || !found.metadata.is_dir() {
			warn_skipped(&found.joined);
			return Err(skipped_directory());
		}
		current = found.resolved;
	}
	Ok((current, names.len()))
}

/// The result of walking the existing part of a path.
struct Walk<'a> {
	/// The deepest checked directory, or the root as given when it is missing.
	checked: PathBuf,
	/// The plain names below it that do not exist.
	missing: Vec<&'a str>,
}

/// The path walk for [`check_directories`]: the root itself must be a
/// directory when it exists, and so must every name below it that exists.
fn walk<'a>(root: &Path, path: &'a Path) -> io::Result<Walk<'a>> {
	let (resolved, names) = split(root, path)?;
	let Some(resolved) = resolved else {
		return Ok(Walk {
			checked: root.to_path_buf(),
			missing: names,
		});
	};
	// Resolve the root again and use only the value that passed the prefix
	// check for everything below.
	let base = root.canonicalize()?;
	let unchecked = resolved;
	let resolved = unchecked.canonicalize()?;
	if resolved != unchecked || !resolved.starts_with(&base) {
		return Err(escapes_root());
	}
	if !resolved.is_dir() {
		warn_skipped(&resolved);
		return Err(skipped_directory());
	}
	let (checked, consumed) = descend(&resolved, &resolved, &names)?;
	Ok(Walk {
		missing: names[consumed..].to_vec(),
		checked,
	})
}

/// Check `path`, which lies under `root`, and return the checked path.
///
/// Every existing directory from the root down must be a plain directory.
/// A missing tail of plain names, a missing root included, is accepted, so a
/// mailbox that has not received anything yet still opens. Callers use the
/// returned path, not the one they passed in.
pub(crate) fn check_directories(root: &Path, path: &Path) -> io::Result<PathBuf> {
	let walked = walk(root, path)?;
	let mut checked = walked.checked;
	checked.extend(walked.missing);
	Ok(checked)
}

/// The walk for [`read`] and [`read_dir`]: the root is opened once and each
/// name below it is opened from the descriptor of its parent. Returns the
/// descriptor of the last directory and its resolved path.
///
/// A missing name is [`io::ErrorKind::NotFound`]. A link is refused by
/// [`refused_link`], and a name that is not a directory is skipped with a
/// warning.
pub(super) fn open_directory(root: &Path, names: &[&str]) -> io::Result<(OwnedFd, PathBuf)> {
	let root_fd = match dir_fd::open_dir(root) {
		Ok(fd) => fd,
		Err(error) if error.raw_os_error() == Some(libc::ENOTDIR) => {
			warn_skipped(root);
			return Err(skipped_directory());
		}
		Err(error) => return Err(error),
	};
	let mut current = root_fd;
	let mut here = root.to_path_buf();
	for name in names {
		#[cfg(test)]
		hook::run();
		let name = OsStr::new(name);
		match dir_fd::probe(current.as_fd(), name)? {
			Probe::Dir(next) => {
				here.push(name);
				current = next;
			}
			Probe::Missing => return Err(not_found()),
			Probe::Link => return Err(refused_link(root, &here, name)),
			Probe::NotDir => {
				warn_skipped(&here.join(name));
				return Err(skipped_directory());
			}
		}
	}
	Ok((current, here))
}

/// Warn about a link met on a walk and return the error it is refused with:
/// `InvalidInput` when it leads outside `root`, `NotFound` when it dangles,
/// loops or leads to a place inside the root.
pub(super) fn refused_link(root: &Path, here: &Path, name: &OsStr) -> io::Error {
	let joined = here.join(name);
	warn_skipped(&joined);
	match joined.canonicalize() {
		Ok(resolved) if !resolved.starts_with(root) => escapes_root(),
		_ => skipped_file(),
	}
}

/// List the directory `path` under `root`, skipping links and special files.
///
/// The listing is taken from the directory the walk opened, so it is that
/// directory even if its path is replaced afterwards.
pub(crate) fn read_dir(root: &Path, path: impl AsRef<Path>) -> io::Result<Entries> {
	let (resolved, names) = split(root, path.as_ref())?;
	let resolved = resolved.ok_or_else(not_found)?;
	let (dir, checked) = open_directory(&resolved, &names)?;
	#[cfg(test)]
	hook::run_after_walk();
	let listing = std::fs::read_dir(dir_fd::listing_path(dir.as_fd()))?;
	Ok(Entries::new(checked, Arc::new(dir), listing))
}

/// Read the regular file `path` under `root`.
pub(crate) fn read(root: &Path, path: impl AsRef<Path>) -> io::Result<Vec<u8>> {
	use std::io::Read;
	let mut bytes = Vec::new();
	open(root, path)?.read_to_end(&mut bytes)?;
	Ok(bytes)
}

/// Open the regular file `path` under `root`, for reading as it is.
///
/// The parents are walked from descriptors. The leaf is opened from its
/// parent's descriptor without following a link or blocking on a FIFO, and is
/// refused unless what was opened is a regular file. A file that is gone is
/// `NotFound`.
pub(crate) fn open(root: &Path, path: impl AsRef<Path>) -> io::Result<std::fs::File> {
	let (resolved, names) = split(root, path.as_ref())?;
	let resolved = resolved.ok_or_else(not_found)?;
	let (leaf, parents) = names.split_last().ok_or_else(escapes_root)?;
	let (dir, here) = open_directory(&resolved, parents)?;
	let leaf = OsStr::new(leaf);
	#[cfg(test)]
	hook::run();
	let file = match dir_fd::open_file_at(dir.as_fd(), leaf) {
		Ok(file) => file,
		Err(error) => {
			return Err(match error.raw_os_error() {
				Some(libc::ENOENT) => not_found(),
				Some(libc::ELOOP) => refused_link(&resolved, &here, leaf),
				_ => error,
			});
		}
	};
	if !file.metadata()?.is_file() {
		warn_skipped(&here.join(leaf));
		return Err(skipped_file());
	}
	Ok(file)
}

/// [`read`], as UTF-8 text.
pub(crate) fn read_to_string(root: &Path, path: impl AsRef<Path>) -> io::Result<String> {
	String::from_utf8(read(root, path)?)
		.map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

/// A seam for tests to change the tree between the check and the open.
#[cfg(test)]
pub(crate) mod hook {
	use std::cell::RefCell;

	thread_local! {
		static BEFORE_OPEN: RefCell<Option<Box<dyn Fn()>>> = const { RefCell::new(None) };
		static AFTER_WALK: RefCell<Option<Box<dyn Fn()>>> = const { RefCell::new(None) };
	}

	pub(in crate::util::fs_walk) fn set_after_walk(action: impl Fn() + 'static) {
		AFTER_WALK.with(|slot| *slot.borrow_mut() = Some(Box::new(action)));
	}

	pub(super) fn run_after_walk() {
		// The slot is released before the action runs, so an action may install
		// the next one.
		let action = AFTER_WALK.with(|slot| slot.borrow_mut().take());
		if let Some(action) = action {
			action();
		}
	}

	pub(crate) fn set(action: impl Fn() + 'static) {
		BEFORE_OPEN.with(|slot| *slot.borrow_mut() = Some(Box::new(action)));
	}

	/// Run the installed action once, before the next step of a walk or write.
	pub(in crate::util::fs_walk) fn run() {
		let action = BEFORE_OPEN.with(|slot| slot.borrow_mut().take());
		if let Some(action) = action {
			action();
		}
	}
}
