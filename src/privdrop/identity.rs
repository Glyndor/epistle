//! The identity a root server that is going to drop to a service user works
//! under until it does.
//!
//! The service user owns the data directory and can have put anything in it
//! before a restart. So, before anything there is read or written, [`enter`]
//! gives the one thread there is the service user's filesystem identity
//! (`setfsuid`, `setfsgid`, and its group alone): the kernel then judges every
//! open, creation, rename and removal as it would judge the service user's,
//! whatever links it meets, and what is created belongs to that user. The
//! threads started later inherit it. The process stays root for everything
//! else, and the drop that follows is unchanged.
//!
//! The operator's own files outside the data directory (keys, credentials, a
//! policy directory) may be readable or writable by root alone. They are
//! reached through the functions here, which try as the service user first
//! and, only when that is refused, give the calling thread root's filesystem
//! identity for that one call. In a process that never entered, they are the
//! plain standard library calls.

use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

/// Who the process works as, and the data directory root does not touch for
/// it.
#[derive(Debug, Clone)]
struct Service {
	uid: u32,
	/// The data directory as the configuration spells it, and resolved.
	data: [PathBuf; 2],
}

impl Service {
	fn new(uid: u32, data_dir: &Path) -> Self {
		let resolved = data_dir
			.canonicalize()
			.unwrap_or_else(|_| data_dir.to_path_buf());
		Self {
			uid,
			data: [data_dir.to_path_buf(), resolved],
		}
	}

	/// Whether `path` is the data directory or a place below it, as written.
	fn holds(&self, path: &Path) -> bool {
		let plain: PathBuf = path
			.components()
			.filter(|part| *part != Component::CurDir)
			.collect();
		self.data.iter().any(|data| plain.starts_with(data))
	}

	/// What is said of a path under the data directory the service user is
	/// refused: root does not read it for them.
	fn refusal(&self, path: &Path) -> io::Error {
		io::Error::new(
			io::ErrorKind::PermissionDenied,
			format!(
				"{} is under the data directory, or leads there, and the service user cannot \
				 use it: run `chown {} {}`, or move it out of the data directory",
				path.display(),
				self.uid,
				path.display()
			),
		)
	}
}

static SERVICE: OnceLock<Service> = OnceLock::new();

/// The filesystem identity of the calling thread; tests stand in for it.
trait Identity {
	/// Ask for `uid`. The kernel answers no error, only what it was before.
	fn ask(&self, uid: u32);
	/// What it is now.
	fn current(&self) -> u32;
}

/// The one the kernel holds.
struct Thread;

/// The value that changes nothing and answers what is in force.
const ASK_ONLY: u32 = u32::MAX;

impl Identity for Thread {
	fn ask(&self, uid: u32) {
		// SAFETY: takes a number and touches no memory.
		unsafe { libc::setfsuid(uid) };
	}

	fn current(&self) -> u32 {
		// SAFETY: as above; the value changes nothing.
		unsafe { libc::setfsuid(ASK_ONLY) }.cast_unsigned()
	}
}

/// Root's filesystem identity on this thread, given back when dropped, also on
/// an early return or a panic. A thread that cannot give it back ends the
/// process: it must not go on as root.
struct AsRoot<'a, I: Identity> {
	identity: &'a I,
	back: u32,
	lost: fn(),
}

impl<'a, I: Identity> AsRoot<'a, I> {
	/// `None` when the process can no longer be root: it has dropped.
	fn take(identity: &'a I, back: u32) -> Option<Self> {
		identity.ask(0);
		(identity.current() == 0).then_some(Self {
			identity,
			back,
			lost: || std::process::abort(),
		})
	}
}

impl<I: Identity> Drop for AsRoot<'_, I> {
	fn drop(&mut self) {
		self.identity.ask(self.back);
		if self.identity.current() != self.back {
			(self.lost)();
		}
	}
}

/// `attempt` as the service user; when that is refused and `path` is not under
/// the data directory, once more as root. What it got is used only when
/// `real` says it does not lie under the data directory either.
fn guarded<I: Identity, T>(
	identity: &I,
	service: Option<&Service>,
	path: &Path,
	attempt: impl Fn() -> io::Result<T>,
	real: impl Fn(&T) -> io::Result<PathBuf>,
) -> io::Result<T> {
	let first = attempt();
	let Some(service) = service else {
		return first;
	};
	match first {
		Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {}
		other => return other,
	}
	if service.holds(path) {
		return Err(service.refusal(path));
	}
	let found = {
		let _root = AsRoot::take(identity, service.uid);
		attempt()?
	};
	if service.holds(&real(&found)?) {
		return Err(service.refusal(path));
	}
	Ok(found)
}

/// Where the file an open descriptor refers to is.
fn place(file: &File) -> io::Result<PathBuf> {
	std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

/// Open the operator's file `path` with `options`.
pub(crate) fn open_with(options: &OpenOptions, path: &Path) -> io::Result<File> {
	guarded(&Thread, SERVICE.get(), path, || options.open(path), place)
}

/// Open the operator's file `path` for reading.
pub(crate) fn open(path: &Path) -> io::Result<File> {
	open_with(OpenOptions::new().read(true), path)
}

/// The bytes of the operator's file `path`.
pub(crate) fn read(path: &Path) -> io::Result<Vec<u8>> {
	let mut bytes = Vec::new();
	open(path)?.read_to_end(&mut bytes)?;
	Ok(bytes)
}

/// The text of the operator's file `path`.
pub(crate) fn read_to_string(path: &Path) -> io::Result<String> {
	let mut text = String::new();
	open(path)?.read_to_string(&mut text)?;
	Ok(text)
}

/// The metadata of the operator's file `path`, a link followed.
pub(crate) fn metadata(path: &Path) -> io::Result<Metadata> {
	if SERVICE.get().is_none() {
		return std::fs::metadata(path);
	}
	// A descriptor of the path alone needs no right to the file itself.
	open_with(
		OpenOptions::new().read(true).custom_flags(libc::O_PATH),
		path,
	)?
	.metadata()
}

/// Run `work`, which writes in the operator's directory `directory`: as the
/// service user, and when that is refused and the directory is outside the
/// data directory, as root. `work` must not wait on anything else.
pub(crate) fn writing<T>(directory: &Path, work: impl Fn() -> io::Result<T>) -> io::Result<T> {
	let first = work();
	let Some(service) = SERVICE.get() else {
		return first;
	};
	match first {
		Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {}
		other => return other,
	}
	if service.holds(directory) {
		return Err(service.refusal(directory));
	}
	let _root = AsRoot::take(&Thread, service.uid);
	// Where the directory, or the nearest one above it that exists, really is.
	if let Some(existing) = directory.ancestors().find(|path| path.exists())
		&& service.holds(&existing.canonicalize()?)
	{
		return Err(service.refusal(directory));
	}
	work()
}

/// Give the process the filesystem identity of `uid` and `gid`, with `gid` as
/// its only group, until the privileges are dropped. It must be called while
/// there is one thread, so that every later one inherits it, and it fails when
/// any step did not take.
pub(crate) fn enter(uid: u32, gid: u32, data_dir: &Path) -> io::Result<()> {
	let threads = std::fs::read_dir("/proc/self/task")?.count();
	if threads != 1 {
		return Err(io::Error::other(format!(
			"{threads} threads already run: the filesystem identity would not cover them all"
		)));
	}
	// SAFETY: these take numbers and touch no memory; `gid` outlives the call
	// that is given its address.
	unsafe {
		libc::setfsgid(gid);
		if libc::setfsgid(ASK_ONLY).cast_unsigned() != gid {
			return Err(io::Error::other("the filesystem group did not change"));
		}
		Thread.ask(uid);
		if Thread.current() != uid {
			return Err(io::Error::other("the filesystem user did not change"));
		}
		// Root's groups would still count: only the service's group does.
		if libc::setgroups(1, &gid) != 0 {
			return Err(io::Error::last_os_error());
		}
	}
	SERVICE
		.set(Service::new(uid, data_dir))
		.map_err(|_| io::Error::other("the service identity was already taken"))
}

/// Whether this process entered the service identity.
#[cfg(test)]
pub(crate) fn entered() -> bool {
	SERVICE.get().is_some()
}

#[cfg(test)]
mod tests;
