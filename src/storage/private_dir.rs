//! Private directory creation, walked and tightened through descriptors.
//!
//! Every name below the root is opened from the descriptor of its parent
//! with `O_NOFOLLOW`, and a missing name is created from that same descriptor
//! with `mkdirat`. The final directory is tightened with `fchmod` on the
//! descriptor it was reached by. A link met on the way is resolved by its
//! path, with `canonicalize` on the joined name, and the walk starts again
//! from the root descriptor along the names that resolution gives. Those names
//! must lie inside the resolved root. The path of the link can have moved
//! since its parent was opened, so the directory it resolves to can differ
//! from the one the link was met in; it is still a directory inside the root.
//! Such restarts are bounded.
//!
//! # What this guarantees
//!
//! The root is chosen by trusted code: it is resolved once, and a root that is
//! itself a link is followed. Below it, a component that is swapped for a link
//! after its parent was opened is not followed: the open fails, the link is
//! resolved, and the walk continues only at a place inside the root. A link
//! that leads outside the root fails with `InvalidInput`, and so does a link
//! that dangles or loops. A regular file in the way fails with
//! `AlreadyExists`. Two creators at once both succeed, because `EEXIST` from
//! `mkdirat` is followed by an open of the name.

use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use crate::util::dir_fd::{self, Probe};

/// How many times one walk may start again after a link was resolved.
const MAX_RESTARTS: usize = 8;

fn escapes_root() -> io::Error {
	io::Error::new(
		io::ErrorKind::InvalidInput,
		"path is not inside its root directory",
	)
}

/// Create `path` and its missing parents with owner-only (`0700`)
/// permissions.
///
/// The mode is pinned at create time (`mkdirat` with `0700`), so the
/// directory is never briefly readable by another user whatever the umask of
/// the process that made it. Only `path` itself is tightened when it already
/// exists with a looser mode: a parent that was there before is left as it
/// is, one created here is `0700`.
///
/// `path` must be `root` joined with plain names, and `root` is chosen by the
/// trusted caller: a missing `root` is created `0700` with its parents, one
/// name at a time below its deepest existing ancestor. A `..`, an absolute
/// tail or a NUL in a name is refused. A link in the way is followed when it
/// resolves to a place inside the root, and refused with `InvalidInput` when it
/// leads out of it; a regular file in the way fails with `AlreadyExists`.
///
/// A caller must not assume that the path it passed names the directory
/// itself: a link on the way decides which directory is created or tightened,
/// and that one is inside the root.
pub(crate) fn create_private_dir(root: &Path, path: &Path) -> io::Result<()> {
	let (root_fd, root_resolved) = bootstrap_root(root)?;
	let tail = path.strip_prefix(root).map_err(|_| escapes_root())?;
	let (leaf, _) = walk(&root_fd, &root_resolved, plain_names(tail)?)?;
	tighten(&leaf)
}

/// The resolved `root`, opened, and created `0700` when missing.
///
/// The part of `root` that exists is resolved once with the path function;
/// the missing names below it are then created one at a time from its
/// descriptor, with the same checks as any other name.
fn bootstrap_root(root: &Path) -> io::Result<(OwnedFd, PathBuf)> {
	let mut existing = root;
	let base = loop {
		match existing.canonicalize() {
			Ok(resolved) => break resolved,
			Err(error) if error.kind() == io::ErrorKind::NotFound => {
				existing = existing.parent().ok_or_else(escapes_root)?;
			}
			Err(error) => return Err(error),
		}
	};
	let tail = root.strip_prefix(existing).map_err(|_| escapes_root())?;
	let base_fd = dir_fd::open_dir(&base)?;
	walk(&base_fd, &base, plain_names(tail)?)
}

/// The plain names of `tail`: `.` is skipped, and anything else that is not a
/// normal name fails.
fn plain_names(tail: &Path) -> io::Result<Vec<OsString>> {
	tail.components()
		.filter_map(|component| match component {
			Component::CurDir => None,
			Component::Normal(name) => Some(Ok(name.to_os_string())),
			_ => Some(Err(escapes_root())),
		})
		.collect()
}

/// What one name below a directory turned out to be.
enum Step {
	/// A directory, opened from its parent's descriptor.
	Dir(OwnedFd),
	/// A link, which the walk resolves before it goes on.
	Link,
}

/// Walk `names` down from the open directory `root_fd`, which is the
/// directory `root`, creating the missing ones. Returns the last directory and
/// its resolved path.
///
/// A link met on the way is resolved with the path function. The result must
/// lie inside `root`, and the walk starts again from `root_fd` along the names
/// it resolves to, at most `MAX_RESTARTS` times.
fn walk(root_fd: &OwnedFd, root: &Path, names: Vec<OsString>) -> io::Result<(OwnedFd, PathBuf)> {
	let mut queue: VecDeque<OsString> = names.into();
	let mut current = root_fd.try_clone()?;
	let mut here = root.to_path_buf();
	let mut restarts = 0;
	while let Some(name) = queue.pop_front() {
		#[cfg(test)]
		hook::run(&here, &name);
		match step(&current, &name)? {
			Step::Dir(next) => {
				current = next;
				here.push(&name);
			}
			Step::Link => {
				restarts += 1;
				if restarts > MAX_RESTARTS {
					return Err(escapes_root());
				}
				for part in resolve_link(root, &here, &name)?.into_iter().rev() {
					queue.push_front(part);
				}
				current = root_fd.try_clone()?;
				here = root.to_path_buf();
			}
		}
	}
	Ok((current, here))
}

/// `name` below `parent`: the existing directory, a new `0700` one, or a link.
fn step(parent: &OwnedFd, name: &OsStr) -> io::Result<Step> {
	match dir_fd::probe(parent.as_fd(), name)? {
		Probe::Dir(next) => return Ok(Step::Dir(next)),
		Probe::Link => return Ok(Step::Link),
		Probe::NotDir => return Err(io::ErrorKind::AlreadyExists.into()),
		Probe::Missing => {}
	}
	match dir_fd::make_dir_at(parent.as_fd(), name, 0o700) {
		Ok(()) => {}
		// Another creator made it first: open what it made.
		Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
		Err(error) => return Err(error),
	}
	match dir_fd::probe(parent.as_fd(), name)? {
		Probe::Dir(next) => Ok(Step::Dir(next)),
		Probe::Link => Ok(Step::Link),
		Probe::NotDir => Err(io::ErrorKind::AlreadyExists.into()),
		// Removed again between the two calls: nothing to walk into.
		Probe::Missing => Err(escapes_root()),
	}
}

/// The names that the link `name` under `here` resolves to, relative to
/// `root`. The link must lead to a place inside `root`; a link that dangles or
/// loops is refused the same way as one that leads out.
fn resolve_link(root: &Path, here: &Path, name: &OsStr) -> io::Result<Vec<OsString>> {
	let resolved = match here.join(name).canonicalize() {
		Ok(resolved) => resolved,
		Err(error)
			if error.kind() == io::ErrorKind::NotFound
				|| error.raw_os_error() == Some(libc::ELOOP) =>
		{
			return Err(escapes_root());
		}
		Err(error) => return Err(error),
	};
	let inside = resolved.strip_prefix(root).map_err(|_| escapes_root())?;
	inside
		.components()
		.map(|component| match component {
			Component::Normal(part) => Ok(part.to_os_string()),
			_ => Err(escapes_root()),
		})
		.collect()
}

/// Set the directory `dir` to `0700`, on its own descriptor.
fn tighten(dir: &OwnedFd) -> io::Result<()> {
	let metadata = File::from(dir.try_clone()?).metadata()?;
	if metadata.permissions().mode() & 0o777 != 0o700 {
		dir_fd::set_mode(dir.as_fd(), 0o700)?;
	}
	Ok(())
}

/// A seam for tests to change the tree between the open of a parent and the
/// open of one of its children. The action runs once and may install the next.
#[cfg(test)]
pub(crate) mod hook {
	use std::cell::RefCell;
	use std::ffi::OsStr;
	use std::path::Path;

	type Action = Box<dyn FnOnce(&Path, &OsStr)>;

	thread_local! {
		static BEFORE_PROBE: RefCell<Option<Action>> = const { RefCell::new(None) };
	}

	/// Install `action` for the next child the walk looks at. It gets the path
	/// of the parent and the name of the child.
	pub(crate) fn set(action: impl FnOnce(&Path, &OsStr) + 'static) {
		BEFORE_PROBE.with(|slot| *slot.borrow_mut() = Some(Box::new(action)));
	}

	pub(super) fn run(parent: &Path, name: &OsStr) {
		let action = BEFORE_PROBE.with(|slot| slot.borrow_mut().take());
		if let Some(action) = action {
			action(parent, name);
		}
	}
}
