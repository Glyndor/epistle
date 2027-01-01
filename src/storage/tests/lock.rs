//! `flock`-based cross-process advisory locks.
//!
//! The unit tests under this module prove the primitive blocks a
//! second holder through the kernel's per-open-file-description
//! semantics. The end-to-end "two store handles survive each other"
//! tests live with their owning store because they exercise the
//! store's mutation API.
//!
//! Same-process flock semantics (Linux): two `open(2)` calls on the
//! same path give two distinct open file descriptions and contend;
//! duplicate file descriptors (from `dup(2)` or `fork(2)`) share a
//! single lock. The tests that need "another holder" therefore open
//! the lock file twice (one per thread) rather than `try_clone()`-ing
//! it.

use std::os::fd::AsRawFd;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use super::super::lock::{
	FileLock, create_data_dir, flock_exclusive_blocking, flock_exclusive_nonblocking,
	open_lock_file,
};

/// `try_acquire` on a free path hands back the lock; dropping the guard
/// frees it for the next caller.
#[test]
fn try_acquire_returns_some_when_no_holder() {
	let dir = tempfile::tempdir().expect("tempdir");
	let path = dir.path().join(".test.lock");
	let lock = FileLock::try_acquire(&path).expect("io ok");
	let lock = lock.expect("free path is acquirable");
	drop(lock);
	// A second acquire after release is allowed.
	let again = FileLock::try_acquire(&path)
		.expect("io ok")
		.expect("reacquired");
	drop(again);
}

/// A second `try_acquire` while a holder keeps an exclusive lock on a
/// different open file description of the same path returns `Ok(None)`
/// (the kernel associates `flock(2)` with the open file description;
/// two descriptions on the same path made from separate `open(2)` calls
/// contend for the lock within one process).
#[test]
fn try_acquire_returns_none_while_held_on_a_distinct_ofd() {
	let dir = tempfile::tempdir().expect("tempdir");
	let path = dir.path().join(".test.lock");

	// The holder thread owns its `File` so the lock releases when the
	// thread unwinds (closing the FD releases the `flock`).
	let (ready_tx, ready_rx) = mpsc::channel::<()>();
	let (release_tx, release_rx) = mpsc::channel::<()>();
	let path_for_holder = path.clone();
	let holder = thread::spawn(move || {
		let holder_file = open_lock_file(&path_for_holder).expect("open in holder");
		flock_exclusive_blocking(holder_file.as_raw_fd()).expect("holder flock");
		ready_tx.send(()).expect("ready");
		release_rx.recv().expect("release");
		// `holder_file` drops on closure exit, releasing the flock.
	});
	ready_rx.recv().expect("wait for ready");

	// Main thread opens the same path under a fresh OFD and tries to
	// take the lock without blocking: the kernel has already granted
	// an exclusive flock on the path, so this attempt must fail with
	// `EWOULDBLOCK`.
	let main_file = open_lock_file(&path).expect("open in main");
	let result = flock_exclusive_nonblocking(main_file.as_raw_fd());
	match result {
		Ok(()) => panic!("flock acquired while another OFD held the exclusive lock"),
		Err(error) if error.raw_os_error() == Some(libc::EWOULDBLOCK) => {}
		Err(other) => panic!("unexpected flock error: {other}"),
	}

	release_tx.send(()).expect("signal release");
	holder.join().expect("holder thread");

	// `holder_file` is gone now (closed by the thread dropping it), so
	// the flock is released; main's OFD can take the lock.
	flock_exclusive_nonblocking(main_file.as_raw_fd()).expect("flock after release");
}

/// `FileLock::try_acquire` walks the same path as the syscall below it:
/// reports `None` while another lock (here, on a distinct OFD of the
/// same path) holds the exclusive `flock`, and `Some` once the holder
/// has dropped.
#[test]
fn try_acquire_filelock_walks_the_nonblocking_flop() {
	let dir = tempfile::tempdir().expect("tempdir");
	let path = dir.path().join(".test.lock");
	let holder = FileLock::acquire(&path).expect("holder file lock");

	let attempt = FileLock::try_acquire(&path).expect("io ok");
	assert!(
		attempt.is_none(),
		"try_acquire on a path another FileLock owns within this process must yield None"
	);

	drop(holder);

	let after = FileLock::try_acquire(&path)
		.expect("io ok")
		.expect("free after release");
	drop(after);
}

/// The blocking `acquire` parks until the holder drops. The test sets
/// a generous upper bound on the wait so a regression that never wakes
/// up surfaces as a hang instead of a silent false-pass.
#[test]
fn acquire_blocks_until_holder_releases() {
	let dir = tempfile::tempdir().expect("tempdir");
	let path = dir.path().join(".test.lock");
	let holder = FileLock::acquire(&path).expect("holder file lock");

	let path_for_waiter = path.clone();
	let (done_tx, done_rx) = mpsc::channel::<()>();
	let waiter = thread::spawn(move || {
		let _guard = FileLock::acquire(&path_for_waiter).expect("acquired after release");
		done_tx.send(()).expect("done");
	});
	// Give the waiter a moment to park on `flock`. If it does not
	// block (a regression that turns `LOCK_EX` into a no-op), the
	// channel receives immediately and the assertion below catches it.
	thread::sleep(Duration::from_millis(50));
	assert!(
		done_rx.try_recv().is_err(),
		"the waiter must still be parked while the holder owns the lock"
	);

	drop(holder);
	done_rx
		.recv_timeout(Duration::from_secs(2))
		.expect("waiter should acquire within 2s after release");
	waiter.join().expect("waiter thread");
}

#[allow(unused_imports)]
use super::super::lock;

/// The lock file of `name` in `dir`.
fn lock_of(dir: &std::path::Path, name: &str) -> std::path::PathBuf {
	crate::storage::locked::lock_path(&dir.join(name))
}

#[test]
fn the_ordered_locks_are_taken_outermost_first() {
	let dir = tempfile::tempdir().expect("tempdir");
	let other = tempfile::tempdir().expect("tempdir");
	let _domains = FileLock::acquire(&lock_of(dir.path(), "domains.toml")).expect("domains");
	let accounts = FileLock::acquire(&lock_of(dir.path(), "accounts.toml")).expect("accounts");
	let keys = FileLock::acquire(&lock_of(dir.path(), "api_keys.toml")).expect("keys");
	// Another data directory is another order.
	let _elsewhere = FileLock::acquire(&lock_of(other.path(), "accounts.toml")).expect("other");
	// A lock given back no longer counts.
	drop(keys);
	drop(accounts);
	let _again = FileLock::acquire(&lock_of(dir.path(), "accounts.toml")).expect("again");
}

#[test]
#[should_panic(expected = "lock order")]
fn the_accounts_lock_is_not_asked_for_under_the_keys_lock() {
	let dir = tempfile::tempdir().expect("tempdir");
	let _keys = FileLock::acquire(&lock_of(dir.path(), "api_keys.toml")).expect("keys");
	let _accounts = FileLock::acquire(&lock_of(dir.path(), "accounts.toml"));
}

#[test]
#[should_panic(expected = "lock order")]
fn the_domains_lock_is_not_asked_for_under_the_accounts_lock() {
	let dir = tempfile::tempdir().expect("tempdir");
	let _accounts = FileLock::acquire(&lock_of(dir.path(), "accounts.toml")).expect("accounts");
	let _domains = FileLock::acquire(&lock_of(dir.path(), "domains.toml"));
}

/// The lifecycle lock precedes the domain state lock.
#[test]
fn the_lifecycle_lock_is_taken_before_the_domains_lock() {
	let dir = tempfile::tempdir().expect("tempdir");
	let _lifecycle =
		FileLock::acquire(&dir.path().join(".dkim-lifecycle.lock")).expect("lifecycle");
	let _domains = FileLock::acquire(&lock_of(dir.path(), "domains.toml")).expect("domains");
}

/// A lock taken on a file that was unlinked from the path is not the lock of
/// the path: the attempt releases it and says the file was replaced, so the
/// caller opens the path again instead of holding a lock nobody else sees.
#[test]
fn a_lock_on_a_file_no_longer_at_the_path_is_not_granted() {
	use super::super::lock::{Attempt, attempt_on};
	let dir = tempfile::tempdir().expect("tempdir");
	let path = lock_of(dir.path(), "replaced");
	let stale = open_lock_file(&path).expect("open before the replacement");
	std::fs::remove_file(&path).expect("unlink the lock file");
	open_lock_file(&path).expect("recreate the path");
	let outcome = attempt_on(&path, stale).expect("attempt");
	assert!(matches!(outcome, Attempt::Replaced));
}

/// The attempt that found its file replaced lets that file's lock go at once,
/// so a following attempt on the path takes the lock of the file there now.
#[test]
fn a_replaced_attempt_releases_its_lock_and_the_path_takes_the_new_file() {
	use super::super::lock::{Attempt, attempt_on};
	let dir = tempfile::tempdir().expect("tempdir");
	let path = lock_of(dir.path(), "released");
	let stale = open_lock_file(&path).expect("open before the replacement");
	std::fs::remove_file(&path).expect("unlink the lock file");
	open_lock_file(&path).expect("recreate the path");
	let outcome = attempt_on(&path, stale).expect("attempt");
	assert!(matches!(outcome, Attempt::Replaced));

	let taken = lock::FileLock::try_acquire(&path).expect("try_acquire");
	assert!(
		taken.is_some(),
		"the file at the path is free after the replacement"
	);
}

#[test]
fn a_store_lock_kept_past_its_deadline_expires_as_busy() {
	let dir = tempfile::tempdir().expect("tempdir");
	let path = lock_of(dir.path(), "store");
	let holder = open_lock_file(&path).expect("open in holder");
	flock_exclusive_blocking(holder.as_raw_fd()).expect("holder flock");
	let waiter = open_lock_file(&path).expect("open in waiter");

	for shared in [false, true] {
		let error = lock::lock_open(&waiter, &path, shared).expect_err("busy lock");
		assert!(lock::is_busy(&error), "{error}");
	}

	drop(holder);
	lock::lock_open(&waiter, &path, false).expect("free lock");
}

#[test]
fn an_account_lock_never_reaches_outside_and_ends_as_busy() {
	use super::super::lock::{account_file_lock, is_busy};
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	std::fs::create_dir(&data).expect("mkdir data");
	assert!(account_file_lock(&data, "../escape", ".test.lock").is_err());
	assert!(account_file_lock(&data, "alice", "../escape").is_err());
	assert_eq!(std::fs::read_dir(dir.path()).expect("read_dir").count(), 1);
	assert_eq!(std::fs::read_dir(&data).expect("read_dir").count(), 0);

	let _held = account_file_lock(&data, "alice", ".test.lock").expect("first");
	let busy = account_file_lock(&data, "alice", ".test.lock").expect_err("held");
	assert!(is_busy(&busy), "{busy}");
}

#[test]
fn acquire_within_no_wait_takes_a_free_lock_and_gives_up_on_a_held_one() {
	let dir = tempfile::tempdir().expect("tempdir");
	let path = dir.path().join(".test.lock");
	let held = FileLock::acquire_within(&path, Duration::ZERO).expect("a free lock");
	let refused = FileLock::acquire_within(&path, Duration::ZERO).map(|_| ());
	assert_eq!(
		refused.expect_err("held").kind(),
		std::io::ErrorKind::TimedOut
	);
	drop(held);
}

/// Linux drops the shared lock when the conversion to exclusive is refused, so
/// another process can hold the store by the time it is shared again.
#[test]
fn a_store_held_exclusively_meanwhile_is_not_shared_again() {
	let dir = tempfile::tempdir().expect("tempdir");
	let first = lock::FileLock::store_shared(dir.path()).expect("first");
	let second = lock::FileLock::store_shared(dir.path()).expect("second");
	first.own_store().expect_err("two hold the store");
	// It succeeds only because the refusal left the first with no lease.
	second.own_store().expect("the other converts");

	let error = first.share_store().expect_err("held exclusively");

	assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
	assert!(error.to_string().starts_with("store is in use"), "{error}");
	drop(second);
	first.share_store().expect("free again");
}

#[test]
fn a_store_is_shared_again_beside_other_readers() {
	let dir = tempfile::tempdir().expect("tempdir");
	let first = lock::FileLock::store_shared(dir.path()).expect("first");
	let reader = lock::FileLock::store_shared(dir.path()).expect("reader");
	first.own_store().expect_err("two hold the store");

	first.share_store().expect("shared beside the reader");

	drop(reader);
	first.own_store().expect("the lease was back and converts");
}

#[test]
fn an_interrupted_call_is_made_again_and_another_error_is_not() {
	use super::super::lock::uninterrupted;
	use std::io::{Error, ErrorKind};
	let mut calls = 0;
	uninterrupted(|| {
		calls += 1;
		match calls {
			1 | 2 => Err(Error::from(ErrorKind::Interrupted)),
			_ => Ok(()),
		}
	})
	.expect("made again");
	assert_eq!(calls, 3);

	let refused = uninterrupted(|| Err(Error::from(ErrorKind::WouldBlock))).expect_err("refused");
	assert_eq!(refused.kind(), ErrorKind::WouldBlock);
}

/// A regular file where the data directory should be is an error, and the file
/// is left as it is: it is not taken for a directory.
#[test]
fn create_data_dir_refuses_a_regular_file_at_its_path() {
	let dir = tempfile::tempdir().expect("tempdir");
	let path = dir.path().join("data");
	std::fs::write(&path, b"not a directory").expect("file");
	let error = create_data_dir(&path).expect_err("a file is not a data directory");
	assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists, "{error}");
	assert_eq!(std::fs::read(&path).expect("file kept"), b"not a directory");
}

/// A dangling link where the data directory should be is an error, and nothing
/// is created behind it.
#[test]
fn create_data_dir_refuses_a_dangling_link_at_its_path() {
	let dir = tempfile::tempdir().expect("tempdir");
	let path = dir.path().join("data");
	let target = dir.path().join("missing");
	std::os::unix::fs::symlink(&target, &path).expect("link");
	assert!(
		create_data_dir(&path).is_err(),
		"a dangling link is refused"
	);
	assert!(!target.exists(), "nothing was created behind the link");
}

/// The mode bits of `path`, without the file type.
fn mode_of(path: &std::path::Path) -> u32 {
	use std::os::unix::fs::PermissionsExt;
	std::fs::metadata(path)
		.expect("metadata")
		.permissions()
		.mode()
		& 0o777
}

/// A missing chain of parents is made, and the data directory is owner-only.
#[test]
fn create_data_dir_makes_missing_parents_and_an_owner_only_data_dir() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("tmp/a/b/data");
	create_data_dir(&data).expect("created");
	assert!(dir.path().join("tmp/a").is_dir(), "parent a exists");
	assert!(dir.path().join("tmp/a/b").is_dir(), "parent b exists");
	assert_eq!(mode_of(&data), 0o700);
}

/// An existing directory keeps its mode, also when reached through a symlink,
/// and the link stays a link.
#[test]
fn create_data_dir_keeps_the_mode_of_an_existing_directory_and_of_a_link_to_it() {
	use std::os::unix::fs::PermissionsExt;
	let dir = tempfile::tempdir().expect("tempdir");
	let real = dir.path().join("real");
	std::fs::create_dir(&real).expect("real");
	std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o755)).expect("mode");
	create_data_dir(&real).expect("existing directory");
	assert_eq!(mode_of(&real), 0o755);

	let link = dir.path().join("link");
	std::os::unix::fs::symlink(&real, &link).expect("link");
	create_data_dir(&link).expect("link to a directory");
	assert_eq!(mode_of(&real), 0o755);
	assert!(
		std::fs::symlink_metadata(&link)
			.expect("meta")
			.file_type()
			.is_symlink(),
		"the link stays a link"
	);
}

/// The store lock over a missing path takes the lock, makes the directory
/// owner-only and the lock file 0600.
#[test]
fn the_store_lock_over_a_missing_path_makes_an_owner_only_directory_and_lock_file() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	let guard = lock::FileLock::store_exclusive(&data).expect("lock taken");
	assert_eq!(mode_of(&data), 0o700);
	assert_eq!(mode_of(&data.join(".store.lock")), 0o600);
	drop(guard);
}
