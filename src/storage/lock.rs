//! Cross-process advisory lock on a sibling file.
//!
//! Every mutation of `accounts.toml`, `app_passwords.toml`, `masked.json`
//! and `api_keys.toml` takes an exclusive [`flock`] on a sibling lock
//! file so the in-flight CLI never races the running server. The CLI
//! and the server are separate processes opening the same path; the
//! kernel blocks (or fails) the second opener so each one reads the
//! fresh on-disk state, applies its change, writes atomically, and only
//! then releases.
//!
//! [`flock`]: https://man7.org/linux/man-pages/man2/flock.2.html

use std::fs::{File, OpenOptions};
use std::os::fd::{AsRawFd, RawFd};
use std::path::Path;

/// Take an exclusive [`flock`] on `fd`, blocking until the kernel grants
/// it. The lock is released when the `File` is closed (which is what
/// `flock(2)` actually does; `LOCK_UN` is best-effort and not required
/// for correctness here).
///
/// [`flock`]: https://man7.org/linux/man-pages/man2/flock.2.html
#[cfg(test)]
pub(crate) fn flock_exclusive_blocking(fd: RawFd) -> std::io::Result<()> {
	loop {
		let result = unsafe { libc::flock(fd, libc::LOCK_EX) };
		if result == 0 {
			return Ok(());
		}
		let error = std::io::Error::last_os_error();
		// A signal delivered while waiting interrupts the call; the lock
		// is still wanted, so wait again.
		if error.kind() != std::io::ErrorKind::Interrupted {
			return Err(error);
		}
	}
}

fn store_in_use() -> std::io::Error {
	std::io::Error::new(
		std::io::ErrorKind::WouldBlock,
		"store is in use; stop the server and wait for other storage operations before migrating; retry startup or offline writes after migration finishes",
	)
}

/// Make `call` again for as long as a signal interrupts it.
pub(crate) fn uninterrupted(mut call: impl FnMut() -> std::io::Result<()>) -> std::io::Result<()> {
	loop {
		match call() {
			Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
			result => return result,
		}
	}
}

/// Try to take an exclusive [`flock`] on `fd` without blocking. Returns
/// `Err` carrying `EWOULDBLOCK` when another holder keeps it; any
/// other error is a real failure.
///
/// [`flock`]: https://man7.org/linux/man-pages/man2/flock.2.html
pub(crate) fn flock_exclusive_nonblocking(fd: RawFd) -> std::io::Result<()> {
	let result = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
	if result == 0 {
		Ok(())
	} else {
		Err(std::io::Error::last_os_error())
	}
}

/// Create `path` empty and readable by its owner alone, if it is not there:
/// a lock file is not a place for anything but the lock.
pub(crate) fn create_private(path: &Path) -> std::io::Result<()> {
	use std::os::unix::fs::OpenOptionsExt;
	OpenOptions::new()
		.create(true)
		.truncate(false)
		.write(true)
		.mode(0o600)
		.open(path)
		.map(drop)
}

/// Open (creating if absent) the lock file at `path`. The file is
/// closed when the last `File` that wraps it drops; the kernel releases
/// the flock at that point.
pub(crate) fn open_lock_file(path: &Path) -> std::io::Result<File> {
	OpenOptions::new()
		.create(true)
		.truncate(false)
		.write(true)
		.read(true)
		.open(path)
}

/// Take the exclusive lock of the account's sidecar file `file` (named in
/// the account's directory), creating the account directory when it is not
/// there yet. The lock is released when the returned file is dropped.
pub(crate) fn account_file_lock(
	data_dir: &Path,
	account: &str,
	file: &str,
) -> std::io::Result<File> {
	let path = crate::util::path_component::AccountName::new(account)?
		.root(data_dir)?
		.file(file)?;
	if let Some(parent) = path.parent() {
		std::fs::create_dir_all(parent)?;
	}
	// Waiting for another holder must not hold up a runtime worker. The wait
	// has a deadline like every other lock wait: a sidecar that stays taken
	// answers as busy instead of holding the request forever.
	crate::util::blocking::may_block(|| lock_file_within(&path, LOCK_WAIT))
}

/// What one attempt at a lock file found.
pub(crate) enum Attempt {
	/// The lock is ours and the file is still the one at the path.
	Held(File),
	/// Another holder keeps the lock.
	Busy,
	/// The lock was taken on a file that is no longer at the path (it was
	/// unlinked or replaced after it was opened): the lock is released and the
	/// caller opens the path again.
	Replaced,
}

/// One attempt at the exclusive lock on the file at `path`, without blocking.
fn attempt(path: &Path) -> std::io::Result<Attempt> {
	attempt_on(path, open_lock_file(path)?)
}

/// The attempt of [`attempt`] on an already open `file`: take the lock, then
/// check that `path` still names that file, because a lock on an unlinked
/// file excludes nobody who opens the path afresh.
pub(crate) fn attempt_on(path: &Path, file: File) -> std::io::Result<Attempt> {
	match flock_exclusive_nonblocking(file.as_raw_fd()) {
		Ok(()) => {}
		Err(error) if error.raw_os_error() == Some(libc::EWOULDBLOCK) => {
			return Ok(Attempt::Busy);
		}
		Err(error) => return Err(error),
	}
	if same_file_at(&file, path)? {
		Ok(Attempt::Held(file))
	} else {
		Ok(Attempt::Replaced)
	}
}

/// True when `path` names the file `open` refers to (same device and inode).
/// A path that no longer exists names no file.
fn same_file_at(open: &File, path: &Path) -> std::io::Result<bool> {
	use std::os::unix::fs::MetadataExt;
	let opened = open.metadata()?;
	match std::fs::metadata(path) {
		Ok(current) => Ok(current.dev() == opened.dev() && current.ino() == opened.ino()),
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
		Err(error) => Err(error),
	}
}

/// Take the exclusive lock on the file at `path`, waiting at most `wait`, and
/// return the locked file. A lock still taken at the deadline is an
/// `io::ErrorKind::TimedOut` error carrying [`LockBusy`].
pub(crate) fn lock_file_within(path: &Path, wait: std::time::Duration) -> std::io::Result<File> {
	let deadline = std::time::Instant::now() + wait;
	loop {
		match attempt(path)? {
			Attempt::Held(file) => return Ok(file),
			Attempt::Busy => {
				#[cfg(test)]
				refused::note(path);
			}
			Attempt::Replaced => {}
		}
		if std::time::Instant::now() >= deadline {
			return Err(std::io::Error::new(
				std::io::ErrorKind::TimedOut,
				LockBusy {
					path: path.to_path_buf(),
				},
			));
		}
		std::thread::sleep(BOUNDED_POLL);
	}
}

/// Lock the already open store lock `file` (named by `path`), shared or
/// exclusive, giving up at `deadline`. A lock still taken then is the same
/// `TimedOut` [`LockBusy`] error as [`lock_file_within`]: the caller changes
/// nothing and answers "try later", never "there is nothing here".
pub(crate) fn lock_open_by(
	file: &File,
	path: &Path,
	shared: bool,
	deadline: std::time::Instant,
) -> std::io::Result<()> {
	use std::fs::TryLockError;
	#[cfg(test)]
	reached::note(path);
	let attempt = || {
		let taken = if shared {
			file.try_lock_shared()
		} else {
			file.try_lock()
		};
		match taken {
			Ok(()) => Ok(true),
			Err(TryLockError::WouldBlock) => Ok(false),
			Err(TryLockError::Error(error)) => Err(error),
		}
	};
	if attempt()? {
		return Ok(());
	}
	// Only a lock that is taken costs the runtime worker a hand-over.
	crate::util::blocking::may_block(|| {
		loop {
			#[cfg(test)]
			refused::note(path);
			if std::time::Instant::now() >= deadline {
				return Err(std::io::Error::new(
					std::io::ErrorKind::TimedOut,
					LockBusy {
						path: path.to_path_buf(),
					},
				));
			}
			std::thread::sleep(BOUNDED_POLL);
			if attempt()? {
				return Ok(());
			}
		}
	})
}

/// [`lock_open_by`] with the store's usual wait, [`LOCK_WAIT`], from now.
pub(crate) fn lock_open(file: &File, path: &Path, shared: bool) -> std::io::Result<()> {
	lock_open_by(file, path, shared, std::time::Instant::now() + LOCK_WAIT)
}

/// An exclusive advisory lock on a sibling file. The lock is released
/// when the guard drops (closing the `File` lets the kernel release the
/// `flock(2)` lock; `LOCK_UN` is fire-and-forget and not required).
#[derive(Debug)]
pub struct FileLock {
	file: File,
	/// Its place in the order of the locks, which tests check.
	#[cfg(test)]
	_ranked: super::lock_order::Ranked,
}

impl FileLock {
	/// Hold shared store access for the lifetime of a server or offline writer.
	/// Migration takes the exclusive counterpart before reading its journal.
	pub(crate) fn store_shared(data_dir: &Path) -> std::io::Result<Self> {
		Self::store(data_dir, libc::LOCK_SH, std::time::Duration::ZERO)
	}

	/// Exclude every server, offline writer and competing migration.
	pub(crate) fn store_exclusive(data_dir: &Path) -> std::io::Result<Self> {
		Self::store(data_dir, libc::LOCK_EX, std::time::Duration::ZERO)
	}

	/// Try to turn a shared store lease into an exclusive one. A refusal may
	/// leave no lease at all: the caller shares the store again.
	pub(crate) fn own_store(&self) -> std::io::Result<()> {
		self.reflock(libc::LOCK_EX)
	}

	/// Share the store lock again after [`Self::own_store`], without waiting:
	/// a refused conversion drops the lease it started from, and another
	/// process may hold the store exclusively by now, which is the error of a
	/// store in use.
	pub(crate) fn share_store(&self) -> std::io::Result<()> {
		self.reflock(libc::LOCK_SH)
			.map_err(|error| match error.kind() {
				std::io::ErrorKind::WouldBlock => store_in_use(),
				_ => error,
			})
	}

	/// Share the store lock again, waiting at most `wait` for another process
	/// that holds it exclusively. `WouldBlock` at the deadline is the error of a
	/// store in use; any other error is returned at once.
	pub(crate) fn share_store_within(&self, wait: std::time::Duration) -> std::io::Result<()> {
		let deadline = std::time::Instant::now() + wait;
		loop {
			match self.reflock(libc::LOCK_SH) {
				Ok(()) => return Ok(()),
				Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
					if std::time::Instant::now() >= deadline {
						return Err(store_in_use());
					}
					std::thread::sleep(BOUNDED_POLL);
				}
				Err(error) => return Err(error),
			}
		}
	}

	/// Convert the lease to `mode` without waiting.
	fn reflock(&self, mode: libc::c_int) -> std::io::Result<()> {
		uninterrupted(|| {
			if unsafe { libc::flock(self.file.as_raw_fd(), mode | libc::LOCK_NB) } == 0 {
				Ok(())
			} else {
				Err(std::io::Error::last_os_error())
			}
		})
	}

	/// Take the store shared, waiting at most `wait` for a holder that has it
	/// exclusively. Used by a server start only.
	pub(crate) fn store_shared_within(
		data_dir: &Path,
		wait: std::time::Duration,
	) -> std::io::Result<Self> {
		Self::store(data_dir, libc::LOCK_SH, wait)
	}

	fn store(
		data_dir: &Path,
		mode: libc::c_int,
		wait: std::time::Duration,
	) -> std::io::Result<Self> {
		use std::os::unix::fs::OpenOptionsExt;
		std::fs::create_dir_all(data_dir)?;
		// Never unlink or replace this file: the inode is the exclusion boundary.
		let file = OpenOptions::new()
			.create(true)
			.truncate(false)
			.read(true)
			.write(true)
			.mode(0o600)
			.custom_flags(libc::O_NOFOLLOW)
			.open(data_dir.join(".store.lock"))?;
		let deadline = std::time::Instant::now() + wait;
		loop {
			if unsafe { libc::flock(file.as_raw_fd(), mode | libc::LOCK_NB) } == 0 {
				return Ok(Self {
					file,
					#[cfg(test)]
					_ranked: Default::default(),
				});
			}
			let error = std::io::Error::last_os_error();
			match error.kind() {
				std::io::ErrorKind::Interrupted => continue,
				std::io::ErrorKind::WouldBlock => {
					if std::time::Instant::now() >= deadline {
						return Err(store_in_use());
					}
					std::thread::sleep(BOUNDED_POLL);
				}
				_ => return Err(error),
			}
		}
	}

	/// Acquire an exclusive lock on `path`, waiting at most [`LOCK_WAIT`].
	/// A lock still taken at the deadline is an `io::ErrorKind::TimedOut`
	/// error carrying [`LockBusy`]. Every caller takes this one, so no
	/// request, listener or background task waits without end.
	pub fn acquire(path: &Path) -> std::io::Result<Self> {
		Self::acquire_within(path, LOCK_WAIT)
	}

	/// Try to acquire an exclusive lock on `path` without blocking.
	/// Returns `Ok(None)` when another holder keeps the lock; the
	/// `Ok(Some(_))` arm means the caller now holds an exclusive lock.
	///
	/// A lock taken on a file that was replaced under the path is released and
	/// the path is opened again, a few times; when it keeps changing the answer
	/// is `Ok(None)`, the same as a busy lock, and the caller tries again.
	pub fn try_acquire(path: &Path) -> std::io::Result<Option<Self>> {
		for _ in 0..REPLACED_RETRIES {
			match attempt(path)? {
				Attempt::Held(file) => return Ok(Some(Self::held(file))),
				Attempt::Busy => {
					#[cfg(test)]
					refused::note(path);
					return Ok(None);
				}
				Attempt::Replaced => {}
			}
		}
		Ok(None)
	}

	fn held(file: File) -> Self {
		FileLock {
			file,
			#[cfg(test)]
			_ranked: Default::default(),
		}
	}

	/// Acquire an exclusive lock on `path`, waiting at most [`BOUNDED_WAIT`].
	/// Another holder that keeps the lock past the bound is an
	/// `io::ErrorKind::TimedOut` error.
	pub fn acquire_bounded(path: &Path) -> std::io::Result<Self> {
		Self::acquire_within(path, BOUNDED_WAIT)
	}

	/// Acquire an exclusive lock on `path`, waiting at most `wait`.
	/// A lock still taken at the deadline is an `io::ErrorKind::TimedOut`
	/// error carrying [`LockBusy`]; [`is_busy`] tells it apart from other
	/// timeouts.
	pub fn acquire_within(path: &Path, wait: std::time::Duration) -> std::io::Result<Self> {
		#[cfg(test)]
		let ranked = super::lock_order::taking(path);
		#[cfg(test)]
		reached::note(path);
		let lock = Self::held(lock_file_within(path, wait)?);
		#[cfg(test)]
		let mut lock = lock;
		#[cfg(test)]
		{
			lock._ranked = ranked;
		}
		Ok(lock)
	}
}

/// The default deadline of [`FileLock::acquire`]: how long a storage write
/// waits for another holder before answering busy. Long enough to ride out
/// a sibling write of a few seconds, short enough that a request never waits
/// without end.
#[cfg(not(test))]
pub const LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(30);
// Short under test, so that a busy lock answers within the time budget of a test.
#[cfg(test)]
pub const LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// How long [`FileLock::acquire_bounded`] waits for a lock another holder keeps,
/// and an upload for the sibling lock of its blob: short, so that a busy lock
/// answers within one second.
pub const BOUNDED_WAIT: std::time::Duration = std::time::Duration::from_secs(1);

/// The pause between two attempts of [`FileLock::acquire_within`].
const BOUNDED_POLL: std::time::Duration = std::time::Duration::from_millis(10);

/// How many times [`FileLock::try_acquire`] opens the path again when the
/// file it locked was replaced under the path.
const REPLACED_RETRIES: usize = 3;

/// The error payload of a bounded lock wait that ran out: the lock file
/// another process keeps.
#[derive(Debug)]
pub struct LockBusy {
	/// The lock file that stayed taken.
	pub path: std::path::PathBuf,
}

impl std::fmt::Display for LockBusy {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		write!(
			f,
			"another epistle process holds {}, try again",
			self.path.display()
		)
	}
}

impl std::error::Error for LockBusy {}

/// True when `error` is a bounded lock wait that ran out ([`LockBusy`]).
pub fn is_busy(error: &std::io::Error) -> bool {
	error.kind() == std::io::ErrorKind::TimedOut
		&& error.get_ref().is_some_and(|inner| inner.is::<LockBusy>())
}

impl Drop for FileLock {
	fn drop(&mut self) {
		// `flock(2)` releases on close anyway, so the explicit `LOCK_UN`
		// is best-effort cleanup. Swallow the error: a release that
		// races a kernel teardown has no caller to surface it to, and
		// re-trying would not yield a different answer.
		let _ = unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
	}
}

/// Tests that need to know a caller keeps asking for a lock it cannot take
/// (a waiter that polls with [`FileLock::try_acquire`] never queues in the
/// kernel) count the refused attempts per lock file.
#[cfg(test)]
pub(crate) mod refused {
	use std::collections::BTreeMap;
	use std::path::{Path, PathBuf};
	use std::sync::Mutex;

	static COUNTS: Mutex<BTreeMap<PathBuf, usize>> = Mutex::new(BTreeMap::new());

	/// Count one [`FileLock::try_acquire`] of `path` that found the lock held.
	pub(crate) fn note(path: &Path) {
		*COUNTS
			.lock()
			.expect("refused")
			.entry(path.to_path_buf())
			.or_insert(0) += 1;
	}

	/// How many refused [`FileLock::try_acquire`] calls on `path` there have been.
	pub(crate) fn refused_attempts(path: &Path) -> usize {
		COUNTS
			.lock()
			.expect("refused")
			.get(path)
			.copied()
			.unwrap_or(0)
	}
}

/// Tests that need to know a thread has got as far as waiting for a lock
/// (to drop a request while its commit waits) register the lock file and
/// are told when [`FileLock::acquire`] is about to wait for it.
#[cfg(test)]
pub(crate) mod reached {
	use std::path::{Path, PathBuf};
	use std::sync::{Arc, Mutex};

	static WATCHED: Mutex<Vec<(PathBuf, Arc<tokio::sync::Semaphore>)>> = Mutex::new(Vec::new());

	/// A counter of the acquires of the lock file `path` that have begun.
	pub(crate) fn watch(path: &Path) -> Arc<tokio::sync::Semaphore> {
		let counter = Arc::new(tokio::sync::Semaphore::new(0));
		WATCHED
			.lock()
			.expect("watched")
			.push((path.to_path_buf(), Arc::clone(&counter)));
		counter
	}

	pub(crate) fn note(path: &Path) {
		for (watched, counter) in WATCHED.lock().expect("watched").iter() {
			if watched == path {
				counter.add_permits(1);
			}
		}
	}
}
