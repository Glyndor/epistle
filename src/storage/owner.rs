//! What a root server told to drop to a service user gives that user at its
//! start.
//!
//! The server works under the service user's filesystem identity until the
//! drop (see `privdrop::identity`), so what it creates is theirs. Releases
//! before this one left files to root. [`hand_over`] gives the ones the server
//! itself makes, by name, to the service user, while the process still is
//! root in full and before anything else is read.
//!
//! The service user owns the data directory and can have put anything in it.
//! Nothing here follows a link in it. [`real_places`] refuses to start on a
//! FIFO or a socket where the server keeps a file of its own, and
//! [`foreign_mail`] on accounts the service user could not read.

mod names;

use std::ffi::OsStr;
use std::fs::{File, Metadata, OpenOptions};
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::util::dir_fd::{self, Probe};

/// The user and group that own the data directory once the privileges are
/// dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Owner {
	pub(crate) uid: u32,
	pub(crate) gid: u32,
}

impl Owner {
	/// The owner to give: only a root process that drops to another user has
	/// one. `user` is the user and group of `[privileges]`.
	pub(crate) fn decide(euid: u32, user: Option<(u32, u32)>) -> Option<Self> {
		let (uid, gid) = user?;
		(euid == 0 && uid != 0).then_some(Self { uid, gid })
	}
}

/// Change the owner of an open file or directory.
pub(crate) fn fchown(file: BorrowedFd<'_>, uid: u32, gid: u32) -> io::Result<()> {
	std::os::unix::fs::fchown(file, Some(uid), Some(gid))
}

/// Whether a change of owner was refused by the system, as some filesystems
/// and containers do.
fn refused(error: &io::Error) -> bool {
	matches!(
		error.raw_os_error(),
		Some(libc::EPERM | libc::EROFS | libc::EOPNOTSUPP)
	)
}

/// The data directory, opened once: a directory, not a link to one. `None`
/// when there is none yet.
pub(crate) fn open_data_dir(data_dir: &Path) -> io::Result<Option<OwnedFd>> {
	match OpenOptions::new()
		.read(true)
		.custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
		.open(data_dir)
	{
		Ok(directory) => Ok(Some(directory.into())),
		Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
		Err(error) => Err(io::Error::new(
			error.kind(),
			format!("{} must be a real directory: {error}", data_dir.display()),
		)),
	}
}

/// The data directory the operator named, their own link followed: the link,
/// and the folder it stands in, must be out of the service user's reach, or
/// they could point it elsewhere.
pub(crate) fn follow_operator_link(data_dir: &Path, uid: u32, gid: u32) -> io::Result<PathBuf> {
	let mut path = data_dir.to_path_buf();
	// A link to a link is followed a few times, each one judged the same way.
	for _ in 0..8 {
		let meta = match std::fs::symlink_metadata(&path) {
			Ok(meta) if meta.file_type().is_symlink() => meta,
			Ok(_) => return Ok(path),
			Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(path),
			Err(error) => return Err(error),
		};
		let folder = path.parent().unwrap_or(Path::new("/"));
		let holds = std::fs::metadata(folder)?;
		if could_replace(
			(holds.mode(), holds.uid(), holds.gid()),
			meta.uid(),
			(uid, gid),
		) {
			return Err(io::Error::other(format!(
				"{} is a link the service user could change: point data_dir at the folder itself, \
				 or keep the link and {} out of their reach",
				path.display(),
				folder.display()
			)));
		}
		path = folder.join(std::fs::read_link(&path)?);
	}
	Err(io::Error::other(format!(
		"{} is a chain of links too long to follow",
		data_dir.display()
	)))
}

/// Whether the user `(uid, gid)` could replace a link of `link_owner` in a
/// folder of `(mode, owner, group)`.
fn could_replace(
	(mode, owner, group): (u32, u32, u32),
	link_owner: u32,
	(uid, gid): (u32, u32),
) -> bool {
	// An owner can give themselves any right over what they own.
	if link_owner == uid || owner == uid {
		return true;
	}
	// In a sticky folder, only the owner of an entry removes it.
	let sticky = mode & 0o1000 != 0;
	!sticky && ((group == gid && mode & 0o020 != 0) || mode & 0o002 != 0)
}

/// The folders that hold one folder for each account, or each day or domain.
const MAIL: &[&str] = &[
	"accounts",
	"blobs",
	"correspondents",
	"reports",
	"dmarc-reports",
];

/// What the first two levels of [`MAIL`], and the folder of each moved
/// account, hold that is not `uid`'s: one line
/// that says how many, names one and gives the command, `None` when there is
/// nothing. A server that ran as root left the accounts to root, and would
/// start as `uid` unable to read them. Nothing here changes an owner, and no
/// link is followed. The files the server itself writes as root in an
/// account's folder before it drops are not counted: [`hand_over`] gives them.
/// The command is for the whole data directory: the same server left the
/// suppression lists and the reports to root too.
pub(crate) fn foreign_mail(
	root: BorrowedFd<'_>,
	data_dir: &Path,
	uid: u32,
	name_and_group: &str,
) -> io::Result<Option<String>> {
	let mut count = 0_usize;
	let mut example = None;
	for folder in MAIL {
		let Ok(top) = dir_fd::open_dir_at(root, OsStr::new(folder)) else {
			continue;
		};
		let path = data_dir.join(folder);
		let mut look = |directory: BorrowedFd<'_>, at: &Path, second: bool| -> io::Result<Vec<_>> {
			let mut below = Vec::new();
			for entry in std::fs::read_dir(dir_fd::listing_path(directory))? {
				let name = entry?.file_name();
				let found = File::from(dir_fd::open_path_at(directory, &name)?).metadata()?;
				if found.file_type().is_symlink() {
					continue;
				}
				let own = second
					&& *folder == "accounts"
					&& found.is_file()
					&& name.to_str().is_some_and(names::of_an_account);
				if found.uid() != uid && !own {
					count += 1;
					example.get_or_insert_with(|| at.join(&name));
				}
				if found.is_dir() && !second {
					below.push(name);
				}
			}
			Ok(below)
		};
		for name in look(top.as_fd(), &path, false)? {
			let Ok(one) = dir_fd::open_dir_at(top.as_fd(), &name) else {
				continue;
			};
			// Moved accounts are one level further down.
			let moved = *folder == "accounts"
				&& name
					.to_str()
					.is_some_and(|name| crate::util::path_component::is_container(&path, name));
			let at = path.join(&name);
			// Nothing is returned for an account folder itself.
			for id in look(one.as_fd(), &at, !moved)? {
				if let Ok(account) = dir_fd::open_dir_at(one.as_fd(), &id) {
					look(account.as_fd(), &at.join(&id), true)?;
				}
			}
		}
	}
	Ok(example.map(|example| {
		format!(
			"{count} entries under the mail folders are not the service user's, such as {}: the \
			 server would start and not be able to read them. Run `chown -R {name_and_group} {}` \
			 and start again",
			example.display(),
			data_dir.display()
		)
	}))
}

/// Refuse to go on when the service user cannot write one of the folders that
/// could not be given to them. Called under their filesystem identity.
pub(crate) fn can_write(owner: &Owner, folders: &[PathBuf]) -> io::Result<()> {
	for folder in folders {
		let probe = folder.join(format!(".write-probe-{}", uuid::Uuid::now_v7()));
		match File::create_new(&probe) {
			Ok(_) => std::fs::remove_file(&probe)?,
			Err(error) => {
				return Err(io::Error::new(
					error.kind(),
					format!(
						"the service user cannot write {} ({error}): run `chown -R {}:{} {}`",
						folder.display(),
						owner.uid,
						owner.gid,
						folder.display()
					),
				));
			}
		}
	}
	Ok(())
}

/// The folders of [`names::FOLDERS`], with each `<parent>/*` made into the
/// folders found in `<parent>`.
fn folders(root: BorrowedFd<'_>) -> io::Result<Vec<(String, Option<names::Writes>)>> {
	let mut found = Vec::new();
	'listed: for (folder, names) in names::FOLDERS {
		let Some(parent) = folder.strip_suffix("/*") else {
			found.push((folder.to_string(), *names));
			continue;
		};
		let mut current = root.try_clone_to_owned()?;
		for part in parent.split('/') {
			current = match dir_fd::open_dir_at(current.as_fd(), OsStr::new(part)) {
				Ok(next) => next,
				Err(_) => continue 'listed,
			};
		}
		for entry in std::fs::read_dir(dir_fd::listing_path(current.as_fd()))? {
			let entry = entry?;
			if let (true, Some(name)) = (entry.file_type()?.is_dir(), entry.file_name().to_str()) {
				found.push((format!("{parent}/{name}"), *names));
			}
		}
	}
	Ok(found)
}

/// What [`hand_over`] did, to be logged once the log is set up.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Handed {
	/// How many files and folders changed owner.
	pub(crate) count: usize,
	/// One line for each thing that was left as it was.
	pub(crate) left: Vec<String>,
	/// The folders that are not the service user's: their change of owner was
	/// refused, or they are on another device.
	pub(crate) unowned: Vec<PathBuf>,
}

/// Refuse a data directory where something that would hang or mislead a start
/// stands at a name of the server's own: a FIFO, a socket or a device where a
/// file or a folder belongs. A link is left to the kernel, which judges what
/// the server then does with it as the service user's act.
pub(crate) fn real_places(root: BorrowedFd<'_>, data_dir: &Path) -> io::Result<()> {
	let refuse = |name: &str, kind: &str| {
		Err(io::Error::new(
			io::ErrorKind::InvalidInput,
			format!(
				"{} must be a {kind}, not another kind of file",
				data_dir.join(name).display()
			),
		))
	};
	'folders: for (folder, names) in folders(root)? {
		let mut current = root.try_clone_to_owned()?;
		let mut walked = PathBuf::new();
		for part in folder.split('/').filter(|part| !part.is_empty()) {
			walked.push(part);
			current = match dir_fd::probe(current.as_fd(), OsStr::new(part))? {
				Probe::Dir(next) => next,
				Probe::Missing | Probe::Link => continue 'folders,
				Probe::NotDir => {
					return refuse(&walked.to_string_lossy(), "folder");
				}
			};
		}
		if names.is_none() {
			continue;
		}
		for entry in std::fs::read_dir(dir_fd::listing_path(current.as_fd()))? {
			let name = entry?.file_name();
			let Some(text) = name.to_str().filter(|name| names::is(names, name)) else {
				continue;
			};
			let found = dir_fd::open_path_at(current.as_fd(), &name)?;
			let kind = File::from(found).metadata()?;
			if !kind.is_file() && !kind.file_type().is_symlink() {
				return refuse(&walked.join(text).to_string_lossy(), "file");
			}
		}
	}
	Ok(())
}

/// Give what an earlier start left to root, among the server's own names, to
/// `owner`. Called while still root, before anything is opened. `from` is the
/// owner that is replaced: root. Every name is opened from the descriptor of
/// its parent without following a link, only a folder or a regular file with
/// a single name changes hands, and nothing on another device is entered.
pub(crate) fn hand_over(
	owner: &Owner,
	root: BorrowedFd<'_>,
	data_dir: &Path,
	from: u32,
	chown: impl FnMut(BorrowedFd<'_>, u32, u32) -> io::Result<()>,
) -> io::Result<Handed> {
	hand_over_on(owner, (root, data_dir), from, chown, |_, meta| meta.dev())
}

/// [`hand_over`], with the device of each folder given by `device`.
fn hand_over_on(
	owner: &Owner,
	(root, data_dir): (BorrowedFd<'_>, &Path),
	from: u32,
	mut chown: impl FnMut(BorrowedFd<'_>, u32, u32) -> io::Result<()>,
	device: impl Fn(&str, &Metadata) -> u64,
) -> io::Result<Handed> {
	let mut done = Handed::default();
	let home = device("", &File::from(root.try_clone_to_owned()?).metadata()?);
	let mut give = |file: &File, path: &Path, done: &mut Handed| -> io::Result<()> {
		match chown(file.as_fd(), owner.uid, owner.gid) {
			Ok(()) => done.count += 1,
			Err(error) if refused(&error) => {
				done.left.push(format!(
					"{} could not be given to the service user ({error}); do it by hand",
					path.display()
				));
				if file.metadata()?.is_dir() {
					done.unowned.push(path.to_path_buf());
				}
			}
			Err(error) => return Err(error),
		}
		Ok(())
	};
	'folders: for (folder, names) in folders(root)? {
		let path = data_dir.join(&folder);
		let mut current = root.try_clone_to_owned()?;
		let mut walked = data_dir.to_path_buf();
		for part in folder.split('/').filter(|part| !part.is_empty()) {
			walked.push(part);
			current = match dir_fd::open_dir_at(current.as_fd(), OsStr::new(part)) {
				Ok(next) => next,
				Err(_) => {
					let line = format!("{} is a link and was not followed", walked.display());
					// Said once, however many folders are listed below it.
					if matches!(
						dir_fd::probe(current.as_fd(), OsStr::new(part)),
						Ok(Probe::Link)
					) && !done.left.contains(&line)
					{
						done.left.push(line);
					}
					continue 'folders;
				}
			};
		}
		let directory = File::from(current.try_clone()?);
		let meta = directory.metadata()?;
		if device(&folder, &meta) != home {
			if (meta.uid(), meta.gid()) != (owner.uid, owner.gid) {
				done.left.push(format!(
					"{} is on another device and was not looked into; give it to the service user by hand",
					path.display()
				));
			}
			done.unowned.push(path);
			continue;
		}
		if meta.uid() == from {
			give(&directory, &path, &mut done)?;
		}
		if names.is_none() {
			continue;
		}
		let mut foreign = 0_usize;
		for entry in std::fs::read_dir(dir_fd::listing_path(current.as_fd()))? {
			let name = entry?.file_name();
			// Without following a link, and without waiting on a FIFO.
			let Ok(file) = dir_fd::open_file_with(current.as_fd(), &name, libc::O_RDONLY, 0) else {
				let ours = name.to_str().is_some_and(|name| names::is(names, name));
				if ours && matches!(dir_fd::probe(current.as_fd(), &name), Ok(Probe::Link)) {
					done.left.push(format!(
						"{} is a link and was not followed",
						path.join(&name).display()
					));
				}
				continue;
			};
			let meta = file.metadata()?;
			if meta.uid() != from || meta.is_dir() {
				continue;
			}
			// A second name could be a file from anywhere in the filesystem.
			let ours = name.to_str().is_some_and(|name| names::is(names, name));
			if ours && meta.is_file() && meta.nlink() == 1 {
				give(&file, &path.join(&name), &mut done)?;
			} else {
				foreign += 1;
			}
		}
		if foreign > 0 {
			done.left.push(format!(
				"{foreign} files in {} are not the server's own and were left as they are",
				path.display()
			));
		}
	}
	Ok(done)
}

#[cfg(test)]
mod tests;
