//! Removing staging directories a run left behind when it was killed or the
//! machine lost power before its [`Stage`](super::Stage) was dropped.
//!
//! A run holds an exclusive lock on its staging directory from the moment
//! it creates it until its `Stage` is dropped. A later run that stages
//! anything, or nothing, sweeps `home` and removes each staging directory it
//! can lock without waiting. A directory whose lock is held belongs to a
//! live run and stays. A link or a non-directory with that name stays too,
//! and is named in a warning.
//!
//! The account owns `home`, so it could rename a directory of its own to a
//! staging name. A directory is cleared only when it carries the marker the
//! run wrote, owned by the sweeping uid, with its own token and its own inode;
//! a directory without one is removed only when it is empty, or
//! when its only entry is a marker a kill left unfinished.

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use super::copy;

const PREFIX: &str = ".epistle-staging-";
const TOKEN_LEN: usize = 16;
/// The file a run writes into its staging directory before anything is
/// handed to the account. It holds the token of the directory's name and the
/// inode of the directory itself, as `{token} {ino}`. It proves that this very
/// directory was made by this program: the account can rename a directory it
/// owns, so the name alone proves nothing, but a marker copied or moved into
/// another directory no longer matches its inode. The device number is left
/// out: it can change at a reboot or a remount, and a leftover of a power cut
/// would then never be swept.
pub(super) const MARKER: &str = ".epistle-staging-marker";
/// The most bytes read from a marker; a token is far shorter.
const MARKER_MAX: u64 = 64;

/// The token of a name [`super::create`] gives a staging directory: the
/// prefix and sixteen characters of the base32 alphabet.
fn token_of(name: &OsStr) -> Option<&str> {
	let token = name.to_str()?.strip_prefix(PREFIX)?;
	let base32 = token
		.bytes()
		.all(|byte| matches!(byte, b'a'..=b'z' | b'2'..=b'7'));
	(token.len() == TOKEN_LEN && base32).then_some(token)
}

/// True when a staging directory owned by `owner` may be swept by a process
/// running as `euid`, in a `home` owned by `home_owner`. Root hands each
/// staging directory to the service account, which owns `home` and can
/// write there anyway; the sweep removes everything by descriptor and
/// follows no link, so the account gains nothing it could not already do.
pub(super) fn may_sweep(owner: u32, euid: u32, home_owner: u32) -> bool {
	owner == euid || owner == home_owner
}

fn flock(dir: &File, operation: libc::c_int) -> io::Result<()> {
	// SAFETY: flock reads a valid descriptor owned by `dir` and an operation
	// constant; it writes nothing.
	if unsafe { libc::flock(dir.as_raw_fd(), operation) } == 0 {
		Ok(())
	} else {
		Err(io::Error::last_os_error())
	}
}

/// Hold an exclusive lock on the staging directory `dir` until the file is
/// closed. Waits for any other holder.
pub(super) fn lock(dir: &File) -> io::Result<()> {
	flock(dir, libc::LOCK_EX)
}

/// The content of the marker of the staging directory `dir` with `token`:
/// `{token} {ino}`, from the open directory itself.
fn marker_text(dir: &File, token: &str) -> io::Result<String> {
	let made = dir.metadata()?;
	Ok(format!("{token} {}", made.ino()))
}

/// Write the marker into the staging directory `dir`, owned by the process
/// that makes it, and sync it to disk. See [`MARKER`] for its content.
pub(super) fn mark(dir: &File, token: &str) -> io::Result<()> {
	let text = marker_text(dir, token)?;
	let mut file = copy::make_file(dir, MARKER)?;
	file.write_all(text.as_bytes())?;
	file.sync_all()
}

/// True when the staging directory `dir`, named `name`, holds a marker that
/// a process running as `owner` wrote: a regular file, not a link, owned by
/// `owner`, whose content is [`marker_text`] of `dir` with the token of
/// `name`.
pub(super) fn marked(dir: &File, name: &Path, owner: u32) -> bool {
	let Some(token) = token_of(name.as_os_str()) else {
		return false;
	};
	let Ok(expected) = marker_text(dir, token) else {
		return false;
	};
	let path = copy::under(dir, MARKER);
	let Ok(node) = copy::open_node(&path, &path) else {
		return false;
	};
	if !node.meta.is_file() || node.meta.uid() != owner {
		return false;
	}
	let Ok(file) = node.file() else {
		return false;
	};
	let mut bytes = Vec::new();
	if file.take(MARKER_MAX).read_to_end(&mut bytes).is_err() {
		return false;
	}
	bytes == expected.as_bytes()
}

/// True when `name` in `home` is still the directory `dir` was opened as.
pub(super) fn is_same(home: &File, name: &Path, dir: &File) -> io::Result<bool> {
	let made = dir.metadata()?;
	match fs::symlink_metadata(copy::under(home, name)) {
		Ok(now) => Ok(now.is_dir() && now.dev() == made.dev() && now.ino() == made.ino()),
		Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
		Err(error) => Err(error),
	}
}

/// Remove every staging directory in `home` that no live run holds, as the
/// process running as `run_as`. Failures are warnings: a leftover that
/// cannot be removed does not stop the command.
pub(super) fn remove_orphans(home: &Path, run_as: u32) {
	let opened = OpenOptions::new()
		.read(true)
		.custom_flags(libc::O_DIRECTORY)
		.open(home);
	let (home_dir, entries) = match opened.and_then(|dir| Ok((dir, fs::read_dir(home)?))) {
		Ok(pair) => pair,
		Err(error) => {
			crate::cli::style::warn(format_args!(
				"could not look for leftover staging directories in {}: {error}",
				home.display()
			));
			return;
		}
	};
	let home_owner = match home_dir.metadata() {
		Ok(meta) => meta.uid(),
		Err(error) => {
			crate::cli::style::warn(format_args!(
				"could not look for leftover staging directories in {}: {error}",
				home.display()
			));
			return;
		}
	};
	for entry in entries {
		let Ok(entry) = entry else {
			continue;
		};
		let name = PathBuf::from(entry.file_name());
		if token_of(name.as_os_str()).is_none() {
			continue;
		}
		if let Err(error) = remove_one(&home_dir, home, &name, home_owner, run_as) {
			crate::cli::style::warn(format_args!(
				"left {} in place: {error}",
				home.join(&name).display()
			));
		}
	}
}

/// True when the staging directory `dir` holds exactly one entry, a regular
/// file named [`MARKER`] owned by `owner`: what a kill during the marker's
/// write leaves behind.
fn only_marker(dir: &File, owner: u32) -> io::Result<bool> {
	let mut entries = fs::read_dir(copy::under(dir, ""))?;
	let Some(entry) = entries.next().transpose()? else {
		return Ok(false);
	};
	if entries.next().is_some() || entry.file_name().as_os_str() != OsStr::new(MARKER) {
		return Ok(false);
	}
	let path = copy::under(dir, MARKER);
	let node = copy::open_node(&path, &path)?;
	Ok(node.meta.is_file() && node.meta.uid() == owner)
}

/// Remove the staging directory `dir`, named `name` in `home`, which carries
/// its marker: everything else first, then the marker, then the directory.
/// The marker goes last, so a directory a failure leaves behind still shows
/// that this program made it.
pub(super) fn remove_marked(home: &File, name: &Path, dir: &File) -> io::Result<()> {
	copy::clear(dir, Some(MARKER))?;
	if !is_same(home, name, dir)? {
		return Err(io::Error::other("it changed while it was swept"));
	}
	fs::remove_file(copy::under(dir, MARKER))?;
	fs::remove_dir(copy::under(home, name))
}

/// Remove one staging directory if no run holds its lock. A held lock is not
/// an error: the directory belongs to a live run. Without a marker only an
/// empty directory goes, or one whose only entry is an unfinished marker: a
/// kill between `mkdir` and the end of the marker's write leaves one of
/// those, and anything else is refused by `remove_dir`.
fn remove_one(
	home: &File,
	home_path: &Path,
	name: &Path,
	home_owner: u32,
	run_as: u32,
) -> io::Result<()> {
	let path = home_path.join(name);
	let dir = OpenOptions::new()
		.read(true)
		.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
		.open(&path)?;
	if !may_sweep(dir.metadata()?.uid(), run_as, home_owner) {
		return Err(io::Error::other(
			"it is owned by neither this user nor the account",
		));
	}
	match flock(&dir, libc::LOCK_EX | libc::LOCK_NB) {
		Ok(()) => {}
		Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
		Err(error) => return Err(error),
	}
	if !is_same(home, name, &dir)? {
		return Err(io::Error::other("it changed while it was swept"));
	}
	if !marked(&dir, name, run_as) {
		if only_marker(&dir, run_as).unwrap_or(false) {
			fs::remove_file(copy::under(&dir, MARKER))?;
		}
		return fs::remove_dir(copy::under(home, name))
			.map_err(|_| io::Error::other("it does not carry the marker of a staging directory"));
	}
	remove_marked(home, name, &dir)
}
