//! Writes, locks, renames and removals confined to a trusted root.
//!
//! The counterpart of [`super::rooted`] for the operations that change the
//! tree or open a file by a name that may not exist yet. Every function takes
//! the trusted directory the data lives under (the data directory, never the
//! mailbox directory it was handed) next to the path it was asked to touch.
//!
//! The path is split once into plain names. Each directory above the final
//! name is opened from the descriptor of its parent with `O_NOFOLLOW`, and the
//! final name is then acted on through the open directory that holds it:
//! `openat` with `O_NOFOLLOW` for the opens, `mkdirat`, `renameat`, `linkat` and
//! `unlinkat` for the changes, and `fchmod` on the descriptor of a directory
//! that was created. No call takes a path string that was checked earlier, so a
//! component swapped for a link after its parent was opened changes nothing: the
//! call acts on the directory the walk opened, or it is refused.
//!
//! What is refused: a `..`, a path that is not under the root, a name that is
//! not one plain name (UTF-8, and free of `/`, a backslash, `.` and NUL, as
//! [`crate::util::path_containment::is_single_name`] decides), and a link met on
//! the way. A link that leads out of
//! the root fails with [`io::ErrorKind::InvalidInput`]. For the opens and for
//! the metadata, a link at the final name fails too. A missing directory is
//! [`io::ErrorKind::NotFound`], as the plain call gave.
//!
//! A link at the final name of a rename, or of a write that replaces the name,
//! is replaced itself and never followed, as the plain call did. A link at the
//! name of [`create_if_absent`] counts as taken.
//!
//! Opening a directory to walk through needs read permission on it, where the
//! plain path call needed only search permission. A directory a caller may
//! search but not read, such as mode `0311`, makes the calls below it fail with
//! `EACCES`.

use std::ffi::OsStr;
use std::fs::{File, Metadata};
use std::io::{self, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;

use uuid::Uuid;

use super::rooted::{not_found, open_directory, refused_link, split};
use crate::util::dir_fd::{self, Probe};

#[cfg(test)]
thread_local! {
	/// Test hook: makes the syncs of [`write_atomic`] fail, as a disk that
	/// refuses to sync would.
	pub(crate) static FAIL_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
	/// Test hook: counts the syncs made by this thread.
	static SYNCS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// The number of syncs this thread has made, for the tests that bound them.
#[cfg(all(test, target_os = "linux"))]
pub(crate) fn sync_calls() -> u32 {
	SYNCS.with(std::cell::Cell::get)
}

/// When a write is synced: where it is made, or later by the caller for a
/// command that makes many writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Durability {
	/// The staged content is synced before its rename, and the directory after
	/// it.
	Each,
	/// The rename is not synced here. Linux syncs the whole filesystem once in
	/// [`sync_deferred`]; elsewhere the content is still synced before the
	/// rename, and the directory is synced once there.
	Deferred,
}

fn escapes_root() -> io::Error {
	io::Error::new(
		io::ErrorKind::InvalidInput,
		"path is not inside its root directory",
	)
}

fn not_regular() -> io::Error {
	io::Error::new(
		io::ErrorKind::InvalidInput,
		"path is not a regular file inside its root directory",
	)
}

fn link_refused() -> io::Error {
	io::Error::new(
		io::ErrorKind::InvalidInput,
		"path is a link inside its root directory",
	)
}

/// The open directory that holds the final name of `path` under `root`, and
/// that name. The root is resolved, and every name above the final one is
/// opened from the descriptor of its parent.
fn holder<'a>(root: &Path, path: &'a Path) -> io::Result<(OwnedFd, &'a str)> {
	let (resolved, names) = split(root, path)?;
	let resolved = resolved.ok_or_else(not_found)?;
	let (leaf, parents) = names.split_last().ok_or_else(escapes_root)?;
	let (dir, _) = open_directory(&resolved, parents)?;
	Ok((dir, *leaf))
}

/// Open the regular file `path` under `root` with `flags` and `mode`. A link
/// at the final name is refused, and so is anything that is not a regular file.
fn open_regular(root: &Path, path: &Path, flags: libc::c_int, mode: u32) -> io::Result<File> {
	let (dir, name) = holder(root, path)?;
	#[cfg(test)]
	super::rooted::hook::run();
	let file =
		dir_fd::open_file_with(dir.as_fd(), OsStr::new(name), flags, mode).map_err(|error| {
			match error.raw_os_error() {
				// A link is not followed, and a directory is not written. A FIFO
				// with no reader cannot be opened for writing without waiting,
				// so it is refused with ENXIO.
				Some(libc::ELOOP) | Some(libc::EISDIR) | Some(libc::ENXIO) => not_regular(),
				_ => error,
			}
		})?;
	if !file.metadata()?.is_file() {
		return Err(not_regular());
	}
	Ok(file)
}

/// Open the regular file `path` under `root` for reading.
pub(crate) fn open_read(root: &Path, path: &Path) -> io::Result<File> {
	open_regular(root, path, libc::O_RDONLY, 0)
}

/// Open, creating it when absent and without truncating it, the regular file
/// `path` under `root` that a lock is taken on.
pub(crate) fn open_lock(root: &Path, path: &Path) -> io::Result<File> {
	open_regular(root, path, libc::O_WRONLY | libc::O_CREAT, 0o666)
}

/// Open, creating it when absent, the regular file `path` under `root` for
/// appending.
pub(crate) fn open_append(root: &Path, path: &Path) -> io::Result<File> {
	open_regular(
		root,
		path,
		libc::O_WRONLY | libc::O_CREAT | libc::O_APPEND,
		0o666,
	)
}

/// Open, creating it with `mode` when absent, the regular file `path` under
/// `root` for appending and reading.
pub(crate) fn open_append_read(root: &Path, path: &Path, mode: u32) -> io::Result<File> {
	open_regular(
		root,
		path,
		libc::O_RDWR | libc::O_CREAT | libc::O_APPEND,
		mode,
	)
}

/// A name next to `name` that no other call uses, for a file that is staged
/// before it is moved to `name`.
fn staging_name(name: &str) -> String {
	format!("{name}.{}.tmp", Uuid::now_v7())
}

/// Create the staging file `staged` inside `dir` with `mode`, failing when the
/// name is taken.
fn create_staged(dir: &OwnedFd, staged: &str, mode: u32) -> io::Result<File> {
	dir_fd::open_file_with(
		dir.as_fd(),
		OsStr::new(staged),
		libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
		mode,
	)
}

/// Remove the staging name `staged` from `dir`. A failure is logged and not
/// returned: the content is already at its final name or not written at all,
/// and the name left behind is a second name for the staged file.
fn remove_staged(dir: &OwnedFd, staged: &str) {
	if let Err(error) = dir_fd::unlink_at(dir.as_fd(), OsStr::new(staged)) {
		tracing::warn!("could not remove a staging name: {error}");
	}
}

/// Sync the content of a staged file, before its name is moved.
fn sync_staged(file: &File) -> io::Result<()> {
	#[cfg(test)]
	{
		SYNCS.with(|calls| calls.set(calls.get() + 1));
		if FAIL_SYNC.with(std::cell::Cell::get) {
			return Err(io::Error::other("sync refused"));
		}
	}
	file.sync_all()
}

/// Sync the content of a staged file before its name is moved, for a write
/// whose directory sync is deferred. Linux leaves it to the `syncfs` of
/// [`sync_deferred`].
#[cfg(target_os = "linux")]
fn sync_before_move(_file: &File) -> io::Result<()> {
	Ok(())
}

/// Sync the content of a staged file before its name is moved, for a write
/// whose directory sync is deferred. Without a `syncfs` the content is synced
/// here.
#[cfg(not(target_os = "linux"))]
fn sync_before_move(file: &File) -> io::Result<()> {
	sync_staged(file)
}

/// Sync the directory a name was renamed into, so the new name survives a
/// power failure.
fn sync_dir(dir: &OwnedFd) -> io::Result<()> {
	#[cfg(test)]
	{
		SYNCS.with(|calls| calls.set(calls.get() + 1));
		if FAIL_SYNC.with(std::cell::Cell::get) {
			return Err(io::Error::other("sync refused"));
		}
	}
	File::from(dir.try_clone()?).sync_all()
}

/// Replace the file `path` under `root` with `bytes` in one rename, so a
/// reader sees the old content or the new one and never a partial write.
///
/// The bytes go to a staging file of a unique name inside the checked
/// directory, created with `O_EXCL`. The staging file is synced before the
/// rename, and the directory after it, so the write is durable when the call
/// returns. The staging file is removed again when the write, the sync or the
/// rename fails.
pub(crate) fn write_atomic(root: &Path, path: &Path, bytes: &[u8]) -> io::Result<()> {
	write_atomic_with(root, path, bytes, Durability::Each)
}

/// [`write_atomic`] with the sync chosen by `durability`. A caller that makes
/// many writes uses [`Durability::Deferred`] for each and calls
/// [`sync_deferred`] once after the last of them, before it reports them.
///
/// An error from the directory sync of [`Durability::Each`] comes after the
/// rename, so the new content may already be in place when the call fails.
pub(crate) fn write_atomic_with(
	root: &Path,
	path: &Path,
	bytes: &[u8],
	durability: Durability,
) -> io::Result<()> {
	let (dir, name) = holder(root, path)?;
	let staged = staging_name(name);
	let mut file = create_staged(&dir, &staged, 0o666)?;
	let written = file.write_all(bytes).and_then(|()| match durability {
		Durability::Each => sync_staged(&file),
		Durability::Deferred => sync_before_move(&file),
	});
	drop(file);
	#[cfg(test)]
	super::rooted::hook::run();
	let moved = written.and_then(|()| {
		dir_fd::rename_at(
			dir.as_fd(),
			OsStr::new(&staged),
			dir.as_fd(),
			OsStr::new(name),
		)
	});
	if let Err(error) = moved {
		remove_staged(&dir, &staged);
		return Err(error);
	}
	match durability {
		Durability::Each => sync_dir(&dir),
		Durability::Deferred => Ok(()),
	}
}

/// Create the file `path` under `root` with `bytes`, owner-only, unless the
/// name is already taken. Returns whether this call created it.
///
/// The bytes are staged under a unique name and linked to the final name, so
/// a reader sees the whole content or no file, and of two writers racing for
/// one name exactly one wins. A link already at the final name is not
/// followed: it counts as taken.
///
/// The directory entry of the new name is synced before the call returns
/// `true`, so the name survives a power failure once the caller has seen it
/// created. The staging name is removed again; when that fails, a warning is
/// logged and the name stays as a second name for the file.
pub(crate) fn create_if_absent(root: &Path, path: &Path, bytes: &[u8]) -> io::Result<bool> {
	let (dir, name) = holder(root, path)?;
	let staged = staging_name(name);
	let mut file = create_staged(&dir, &staged, 0o600)?;
	let written = file.write_all(bytes).and_then(|()| file.sync_all());
	drop(file);
	#[cfg(test)]
	super::rooted::hook::run();
	let linked = written.and_then(|()| {
		dir_fd::link_at(
			dir.as_fd(),
			OsStr::new(&staged),
			dir.as_fd(),
			OsStr::new(name),
		)
	});
	remove_staged(&dir, &staged);
	match linked {
		Ok(()) => {
			File::from(dir.try_clone()?).sync_all()?;
			Ok(true)
		}
		Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(false),
		Err(error) => Err(error),
	}
}

/// Move `from` to `to`, both under `root`. Each operand is held on its own:
/// its directory is walked from descriptors, and the move is made between the
/// two open directories.
pub(crate) fn rename(root: &Path, from: &Path, to: &Path) -> io::Result<()> {
	let (from_dir, from) = holder(root, from)?;
	let (to_dir, to) = holder(root, to)?;
	#[cfg(test)]
	super::rooted::hook::run();
	dir_fd::rename_at(
		from_dir.as_fd(),
		OsStr::new(from),
		to_dir.as_fd(),
		OsStr::new(to),
	)
}

/// Remove the file `path` under `root`. A link at the final name is removed
/// itself, not what it points at.
pub(crate) fn remove_file(root: &Path, path: &Path) -> io::Result<()> {
	let (dir, name) = holder(root, path)?;
	#[cfg(test)]
	super::rooted::hook::run();
	dir_fd::unlink_at(dir.as_fd(), OsStr::new(name))
}

/// The metadata of `path`, which must exist under `root`. The final name is
/// read as a path descriptor, so a link there is seen as a link, and it is
/// refused.
pub(crate) fn metadata(root: &Path, path: &Path) -> io::Result<Metadata> {
	let (dir, name) = holder(root, path)?;
	#[cfg(test)]
	super::rooted::hook::run();
	let found = File::from(dir_fd::open_path_at(dir.as_fd(), OsStr::new(name))?).metadata()?;
	if found.file_type().is_symlink() {
		return Err(link_refused());
	}
	Ok(found)
}

/// Create one directory under `root`, returning false when its name is taken.
pub(crate) fn create_dir(root: &Path, path: &Path) -> io::Result<bool> {
	let (dir, name) = holder(root, path)?;
	#[cfg(test)]
	super::rooted::hook::run();
	match dir_fd::make_dir_at(dir.as_fd(), OsStr::new(name), 0o777) {
		Ok(()) => Ok(true),
		Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(false),
		Err(error) => Err(error),
	}
}

/// Create the directory `path` and the missing ones above it, all under
/// `root`. Each name is looked up in the directory the walk holds, a name that
/// is missing is created with `mkdirat`, and the directory it leads to is
/// opened from that same descriptor before the next name is looked up.
pub(crate) fn create_dir_all(root: &Path, path: &Path) -> io::Result<()> {
	let (resolved, names) = split(root, path)?;
	let resolved = resolved.ok_or_else(not_found)?;
	let mut current = dir_fd::open_dir(&resolved)?;
	let mut here = resolved.clone();
	for name in names {
		#[cfg(test)]
		super::rooted::hook::run();
		let child = OsStr::new(name);
		current = match dir_fd::probe(current.as_fd(), child)? {
			Probe::Dir(next) => next,
			Probe::Missing => {
				match dir_fd::make_dir_at(current.as_fd(), child, 0o777) {
					Ok(()) => {}
					// Another writer made it first; the open below decides what it is.
					Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
					Err(error) => return Err(error),
				}
				dir_fd::open_dir_at(current.as_fd(), child)?
			}
			Probe::Link => return Err(refused_link(&resolved, &here, child)),
			Probe::NotDir => return Err(io::Error::from_raw_os_error(libc::ENOTDIR)),
		};
		here.push(name);
	}
	Ok(())
}

/// Sync the directory `path` under `root` with one `syncfs` on its descriptor,
/// which makes every write made so far to its filesystem durable. The walk
/// to the directory refuses a link on the way, as the other calls here do.
#[cfg(target_os = "linux")]
pub(crate) fn syncfs_dir(root: &Path, path: &Path) -> io::Result<()> {
	#[cfg(test)]
	SYNCS.with(|calls| calls.set(calls.get() + 1));
	let (resolved, names) = split(root, path)?;
	let resolved = resolved.ok_or_else(not_found)?;
	let (dir, _) = open_directory(&resolved, &names)?;
	dir_fd::syncfs(dir.as_fd())
}

/// Make the [`Durability::Deferred`] writes made under the directory `path` of
/// `root` durable, before the caller reports them. One `syncfs` of the
/// filesystem does it on Linux. The call blocks the thread that makes it until
/// the filesystem is flushed, so it belongs on the blocking pool or inside
/// [`crate::util::blocking::may_block`].
#[cfg(target_os = "linux")]
pub(crate) fn sync_deferred(root: &Path, path: &Path) -> io::Result<()> {
	syncfs_dir(root, path)
}

/// Make the [`Durability::Deferred`] writes made under the directory `path` of
/// `root` durable, before the caller reports them. Their content was synced
/// before each rename, so the directory sync is what is left.
#[cfg(not(target_os = "linux"))]
pub(crate) fn sync_deferred(root: &Path, path: &Path) -> io::Result<()> {
	let (resolved, names) = split(root, path)?;
	let resolved = resolved.ok_or_else(not_found)?;
	let (dir, _) = open_directory(&resolved, &names)?;
	File::from(dir).sync_all()
}

/// Write private bytes durably before the rename, then sync the parent so
/// a later read cannot trust an empty file left by a power failure.
pub(crate) fn write_secret(root: &Path, path: &Path, bytes: &[u8]) -> io::Result<()> {
	let (dir, name) = holder(root, path)?;
	let staged = staging_name(name);
	let mut file = create_staged(&dir, &staged, 0o600)?;
	let synced = file.write_all(bytes).and_then(|()| file.sync_all());
	drop(file);
	if let Err(error) = synced {
		remove_staged(&dir, &staged);
		return Err(error);
	}
	#[cfg(test)]
	super::rooted::hook::run();
	if let Err(error) = dir_fd::rename_at(
		dir.as_fd(),
		OsStr::new(&staged),
		dir.as_fd(),
		OsStr::new(name),
	) {
		remove_staged(&dir, &staged);
		return Err(error);
	}
	File::from(dir.try_clone()?).sync_all()
}
