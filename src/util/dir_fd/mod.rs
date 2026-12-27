//! Calls made from a directory descriptor, one plain name at a time.
//!
//! Each function takes the descriptor of a directory that is already open and
//! one name, and the kernel resolves that name against the open directory.
//! The name is never joined to a path, so a component swapped for a link
//! after its parent was opened cannot redirect the call. Names are checked
//! before any call: a name must be one plain component, so an empty name,
//! `.`, `..`, a name with a slash and a name with a NUL byte are refused with
//! [`io::ErrorKind::InvalidInput`] and nothing is touched.
//!
//! Only [`open_dir`] follows links, and it is for a root that trusted code
//! chose. Every other open passes `O_NOFOLLOW`, so a link at a name fails
//! with `ELOOP`, and [`probe`] reports it as [`Probe::Link`].

use std::ffi::{CString, OsStr};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

#[cfg(test)]
mod tests;

/// What is found at one name below an open directory.
pub(crate) enum Probe {
	/// A directory, opened without following anything.
	Dir(OwnedFd),
	/// A link, whatever it points at.
	Link,
	/// Something that is not a directory and not a link.
	NotDir,
	/// Nothing at that name.
	Missing,
}

/// A name as a C string, or `InvalidInput` when it is not one plain component.
fn component(name: &OsStr) -> io::Result<CString> {
	let bytes = name.as_bytes();
	let plain = !bytes.is_empty()
		&& bytes != b"."
		&& bytes != b".."
		&& !bytes.iter().any(|byte| *byte == b'/' || *byte == 0);
	if !plain {
		return Err(io::ErrorKind::InvalidInput.into());
	}
	CString::new(bytes).map_err(|_| io::ErrorKind::InvalidInput.into())
}

/// A path as a C string, or `InvalidInput` when it holds a NUL byte.
fn c_path(path: &Path) -> io::Result<CString> {
	CString::new(path.as_os_str().as_bytes()).map_err(|_| io::ErrorKind::InvalidInput.into())
}

/// Run a libc call that returns `-1` on failure, again while it is interrupted.
fn retry(mut call: impl FnMut() -> libc::c_int) -> io::Result<libc::c_int> {
	loop {
		let result = call();
		if result != -1 {
			return Ok(result);
		}
		let error = io::Error::last_os_error();
		if error.kind() != io::ErrorKind::Interrupted {
			return Err(error);
		}
	}
}

/// Take ownership of a descriptor that a successful `open` returned.
fn own(fd: libc::c_int) -> OwnedFd {
	// SAFETY: `fd` is a new descriptor returned by a successful `open` or
	// `openat`, and nothing else holds it.
	unsafe { OwnedFd::from_raw_fd(fd) }
}

/// Open the directory at `path`, following links: for a root that trusted
/// code chose and has already resolved.
pub(crate) fn open_dir(path: &Path) -> io::Result<OwnedFd> {
	let path = c_path(path)?;
	let flags = libc::O_DIRECTORY | libc::O_CLOEXEC;
	let fd = retry(|| {
		// SAFETY: `path` is a live NUL-terminated string for the whole call.
		unsafe { libc::open(path.as_ptr(), flags) }
	})?;
	Ok(own(fd))
}

/// Open the directory `name` inside the open directory `parent`, without
/// following a link at `name`.
pub(crate) fn open_dir_at(parent: BorrowedFd<'_>, name: &OsStr) -> io::Result<OwnedFd> {
	let name = component(name)?;
	let flags = libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
	let fd = retry(|| {
		// SAFETY: `parent` is an open descriptor for the whole call and `name`
		// is a live NUL-terminated string.
		unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags) }
	})?;
	Ok(own(fd))
}

/// Open the file `name` inside the open directory `parent` for reading. A link
/// at `name` fails with `ELOOP`, and a FIFO does not block the open: the
/// caller checks the file type of what was opened.
pub(crate) fn open_file_at(parent: BorrowedFd<'_>, name: &OsStr) -> io::Result<File> {
	open_file_with(parent, name, libc::O_RDONLY, 0)
}

/// Open the file `name` inside the open directory `parent` with `flags`, and
/// `mode` before the umask when the flags create it. The open never follows a
/// link at `name` and never blocks on a FIFO.
pub(crate) fn open_file_with(
	parent: BorrowedFd<'_>,
	name: &OsStr,
	flags: libc::c_int,
	mode: u32,
) -> io::Result<File> {
	let name = component(name)?;
	let flags = flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
	let fd = retry(|| {
		// SAFETY: `parent` is an open descriptor for the whole call and `name`
		// is a live NUL-terminated string.
		unsafe {
			libc::openat(
				parent.as_raw_fd(),
				name.as_ptr(),
				flags,
				mode as libc::mode_t,
			)
		}
	})?;
	Ok(File::from(own(fd)))
}

/// Open the entry `name` inside the open directory `parent` as a path
/// descriptor: no read or write right is taken, and a link at `name` is opened
/// itself, so its metadata can be read without following it.
pub(crate) fn open_path_at(parent: BorrowedFd<'_>, name: &OsStr) -> io::Result<OwnedFd> {
	let name = component(name)?;
	let flags = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
	let fd = retry(|| {
		// SAFETY: `parent` is an open descriptor for the whole call and `name`
		// is a live NUL-terminated string.
		unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags) }
	})?;
	Ok(own(fd))
}

/// Sync the filesystem that holds the open directory `dir` with one `syncfs`:
/// every write made to that filesystem before the call, the files staged in
/// `dir` included, is on disk when the call returns.
#[cfg(target_os = "linux")]
pub(crate) fn syncfs(dir: BorrowedFd<'_>) -> io::Result<()> {
	retry(|| {
		// SAFETY: `dir` is an open descriptor for the whole call.
		unsafe { libc::syncfs(dir.as_raw_fd()) }
	})?;
	Ok(())
}

/// Move the entry `from` inside the open directory `from_parent` to `to` inside
/// the open directory `to_parent`. Neither name is followed: a link is moved
/// itself, and a link at `to` is replaced.
pub(crate) fn rename_at(
	from_parent: BorrowedFd<'_>,
	from: &OsStr,
	to_parent: BorrowedFd<'_>,
	to: &OsStr,
) -> io::Result<()> {
	let from = component(from)?;
	let to = component(to)?;
	retry(|| {
		// SAFETY: both descriptors are open for the whole call and both names
		// are live NUL-terminated strings.
		unsafe {
			libc::renameat(
				from_parent.as_raw_fd(),
				from.as_ptr(),
				to_parent.as_raw_fd(),
				to.as_ptr(),
			)
		}
	})?;
	Ok(())
}

/// Add a second name, `to` inside the open directory `to_parent`, for the file
/// `from` inside the open directory `from_parent`. A link at `from` is not
/// followed, and an existing entry at `to` fails with `AlreadyExists`.
pub(crate) fn link_at(
	from_parent: BorrowedFd<'_>,
	from: &OsStr,
	to_parent: BorrowedFd<'_>,
	to: &OsStr,
) -> io::Result<()> {
	let from = component(from)?;
	let to = component(to)?;
	retry(|| {
		// SAFETY: both descriptors are open for the whole call and both names
		// are live NUL-terminated strings.
		unsafe {
			libc::linkat(
				from_parent.as_raw_fd(),
				from.as_ptr(),
				to_parent.as_raw_fd(),
				to.as_ptr(),
				0,
			)
		}
	})?;
	Ok(())
}

/// Remove the entry `name` inside the open directory `parent`. A link is
/// removed itself, and a directory is refused as `unlink` refuses it.
pub(crate) fn unlink_at(parent: BorrowedFd<'_>, name: &OsStr) -> io::Result<()> {
	let name = component(name)?;
	retry(|| {
		// SAFETY: `parent` is an open descriptor for the whole call and `name`
		// is a live NUL-terminated string.
		unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), 0) }
	})?;
	Ok(())
}

/// Create the directory `name` inside the open directory `parent`, with
/// `mode` before the umask. An existing entry of any kind, a link included,
/// fails with `AlreadyExists`.
pub(crate) fn make_dir_at(parent: BorrowedFd<'_>, name: &OsStr, mode: u32) -> io::Result<()> {
	let name = component(name)?;
	retry(|| {
		// SAFETY: `parent` is an open descriptor for the whole call and `name`
		// is a live NUL-terminated string.
		unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), mode as libc::mode_t) }
	})?;
	Ok(())
}

/// Whether `name` inside the open directory `parent` is a link. The entry
/// itself is examined, never what it points at.
pub(crate) fn is_symlink_at(parent: BorrowedFd<'_>, name: &OsStr) -> io::Result<bool> {
	let name = component(name)?;
	// SAFETY: a zeroed `stat` is a valid value of this plain C structure, and
	// `fstatat` overwrites it before it is read.
	let mut stat: libc::stat = unsafe { std::mem::zeroed() };
	retry(|| {
		// SAFETY: `parent` is an open descriptor, `name` is a live NUL-terminated
		// string and `stat` is a valid buffer for the whole call.
		unsafe {
			libc::fstatat(
				parent.as_raw_fd(),
				name.as_ptr(),
				&mut stat,
				libc::AT_SYMLINK_NOFOLLOW,
			)
		}
	})?;
	Ok((stat.st_mode & libc::S_IFMT) == libc::S_IFLNK)
}

/// What is at `name` inside the open directory `parent`: a directory, a link,
/// something else, or nothing. Links are reported, never followed.
pub(crate) fn probe(parent: BorrowedFd<'_>, name: &OsStr) -> io::Result<Probe> {
	match open_dir_at(parent, name) {
		Ok(fd) => Ok(Probe::Dir(fd)),
		Err(error) => match error.raw_os_error() {
			Some(libc::ENOENT) => Ok(Probe::Missing),
			Some(libc::ELOOP) => Ok(Probe::Link),
			// Some kernels report a link as `ENOTDIR` when a directory is
			// asked for, so the entry is examined before it is called a file.
			Some(libc::ENOTDIR) if is_symlink_at(parent, name)? => Ok(Probe::Link),
			Some(libc::ENOTDIR) => Ok(Probe::NotDir),
			_ => Err(error),
		},
	}
}

/// Set the permission bits of the open directory `fd` to `mode`.
pub(crate) fn set_mode(fd: BorrowedFd<'_>, mode: u32) -> io::Result<()> {
	retry(|| {
		// SAFETY: `fd` is an open descriptor for the whole call.
		unsafe { libc::fchmod(fd.as_raw_fd(), mode as libc::mode_t) }
	})?;
	Ok(())
}

/// A path through which the directory open at `fd` can be listed. It names
/// the directory the descriptor refers to, so a listing taken through it is
/// of that directory even after its path was renamed or replaced. The path is
/// valid while `fd` is open.
pub(crate) fn listing_path(fd: BorrowedFd<'_>) -> PathBuf {
	PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()))
}
