//! The mod-sequence counter of a mailbox only goes up, one step for each caller,
//! however many callers there are at the same moment.

use super::super::{lock, next_counter, read_counter};
use crate::util::fs_walk::rooted_write;
use std::collections::HashSet;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

#[test]
fn callers_at_the_same_time_each_get_their_own_modseq() {
	for _ in 0..10 {
		let dir = tempfile::tempdir().expect("tempdir");
		let start = Arc::new(Barrier::new(8));
		let handles: Vec<_> = (0..8)
			.map(|_| {
				let (path, start) = (dir.path().to_path_buf(), start.clone());
				std::thread::spawn(move || {
					start.wait();
					(0..10)
						.map(|_| next_counter(&path, &path).expect("every caller gets a modseq"))
						.collect::<Vec<u64>>()
				})
			})
			.collect();
		let mut all: Vec<u64> = handles
			.into_iter()
			.flat_map(|handle| handle.join().expect("caller"))
			.collect();
		let distinct: HashSet<u64> = all.iter().copied().collect();
		assert_eq!(distinct.len(), all.len(), "a modseq was given twice");
		all.sort_unstable();
		let first = all[0];
		assert_eq!(
			all,
			(first..first + 80).collect::<Vec<u64>>(),
			"the counter has gaps"
		);
	}
}

#[cfg(unix)]
#[test]
fn the_root_is_the_data_dir_so_a_linked_account_is_refused() {
	let data = tempfile::tempdir().expect("data");
	let outside = tempfile::tempdir().expect("outside");
	std::fs::write(outside.path().join(".modseqctr"), "41").expect("counter");
	std::fs::create_dir_all(data.path().join("accounts")).expect("mkdir");
	let account = data.path().join("accounts").join("alice");
	std::os::unix::fs::symlink(outside.path(), &account).expect("link");
	// The counter behind the link is neither read nor written: the call is
	// refused and the value outside stays as it was.
	let error = next_counter(data.path(), &account).expect_err("refused");
	assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
	assert_eq!(
		std::fs::read_to_string(outside.path().join(".modseqctr")).expect("read"),
		"41"
	);
}

#[test]
fn a_lock_that_cannot_be_taken_refuses_the_call_and_keeps_the_counter() {
	let dir = tempfile::tempdir().expect("tempdir");
	assert_eq!(next_counter(dir.path(), dir.path()).expect("first"), 2);
	// A directory in the lock's place cannot be opened as the lock file.
	std::fs::remove_file(dir.path().join(".modseq_lock")).expect("remove");
	std::fs::create_dir(dir.path().join(".modseq_lock")).expect("mkdir");
	next_counter(dir.path(), dir.path()).expect_err("no lock, no modseq");
	assert_eq!(read_counter(dir.path(), dir.path()), 2);
}

#[test]
fn an_exhausted_counter_is_an_error_and_does_not_wrap() {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::write(dir.path().join(".modseqctr"), u64::MAX.to_string()).expect("counter");
	next_counter(dir.path(), dir.path()).expect_err("exhausted");
	assert_eq!(read_counter(dir.path(), dir.path()), u64::MAX);
}

#[test]
fn a_lock_in_a_folder_that_does_not_exist_is_not_found_and_creates_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let missing = dir.path().join("missing");
	let error = lock(dir.path(), &missing).expect_err("no folder, no lock");
	assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
	assert!(!missing.exists(), "the folder was created");
}

#[cfg(unix)]
#[test]
fn a_lock_file_that_is_a_link_outside_the_root_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let outside = tempfile::tempdir().expect("outside");
	let target = outside.path().join("target");
	std::fs::write(&target, "keep").expect("write");
	let link = dir.path().join(".modseq_lock");
	std::os::unix::fs::symlink(&target, &link).expect("link");
	lock(dir.path(), dir.path()).expect_err("a link is not a lock file");
	assert_eq!(std::fs::read_to_string(&target).expect("read"), "keep");
	assert!(
		std::fs::symlink_metadata(&link)
			.expect("link")
			.file_type()
			.is_symlink(),
		"the link was replaced"
	);
}

#[test]
fn a_lock_file_removed_while_waited_for_is_made_again_and_taken() {
	let dir = tempfile::tempdir().expect("tempdir");
	let root = dir.path().to_path_buf();
	let path = root.join(".modseq_lock");
	let held = lock(&root, &root).expect("first lock");
	// An open descriptor keeps the removed inode allocated, so the new file cannot reuse its number.
	let removed = std::fs::File::open(&path).expect("open the lock file to keep its inode");
	let waiter = {
		let root = root.clone();
		std::thread::spawn(move || lock(&root, &root))
	};
	wait_until_waited_for(&path, "the waiter never blocked");
	std::fs::remove_file(&path).expect("remove the lock file");
	drop(held);
	let guard = join_before_deadline(waiter, "the waiter never finished").expect("taken again");
	let guard_meta = guard.metadata().expect("metadata");
	let removed_meta = removed.metadata().expect("removed metadata");
	let now = std::fs::metadata(&path).expect("made again");
	assert_ne!(
		(guard_meta.dev(), guard_meta.ino()),
		(removed_meta.dev(), removed_meta.ino()),
		"the removed file was taken"
	);
	assert_eq!(
		(now.dev(), now.ino()),
		(guard_meta.dev(), guard_meta.ino()),
		"the name does not name the lock that was taken"
	);
}

#[test]
fn a_lock_file_replaced_seven_times_under_a_waiter_is_still_taken() {
	let dir = tempfile::tempdir().expect("tempdir");
	replaced_under_a_waiter(dir.path(), 7).expect("taken after seven replacements");
}

#[test]
fn a_lock_file_replaced_eight_times_under_a_waiter_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let error =
		replaced_under_a_waiter(dir.path(), 8).expect_err("refused after eight replacements");
	assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
}

/// Hold the lock, start a waiter, and replace the lock file `replacements`
/// times. Each replacement waits until the waiter is blocked on the file it
/// replaces, so every attempt of the waiter finds a new inode.
fn replaced_under_a_waiter(root: &Path, replacements: usize) -> std::io::Result<std::fs::File> {
	let path = root.join(".modseq_lock");
	let tmp = root.join(".modseq_next");
	let mut held = lock(root, root).expect("first lock");
	let waiter = {
		let root = root.to_path_buf();
		std::thread::spawn(move || lock(&root, &root))
	};
	for _ in 0..replacements {
		wait_until_waited_for(&path, "the waiter never blocked");
		// The new file is locked and named before the old one is released.
		let next = replace_lock_file(root, &tmp, &path);
		drop(std::mem::replace(&mut held, next));
	}
	drop(held);
	join_before_deadline(waiter, "the waiter never finished")
}

/// Create `tmp` locked and rename it over `path`.
fn replace_lock_file(root: &Path, tmp: &Path, path: &Path) -> std::fs::File {
	let file = rooted_write::open_lock(root, tmp).expect("new lock file");
	file.lock().expect("lock new file");
	rooted_write::rename(root, tmp, path).expect("replace lock file");
	file
}

/// Wait until a waiter has found the lock at `path` taken twice more, so at
/// least one of those attempts was made after this call began: the waiter
/// asks again and again instead of queueing in the kernel.
fn wait_until_waited_for(path: &Path, what: &str) {
	let asked = crate::storage::lock::refused::refused_attempts(path) + 2;
	let deadline = Instant::now() + Duration::from_secs(30);
	while crate::storage::lock::refused::refused_attempts(path) < asked {
		assert!(Instant::now() < deadline, "{what}");
		std::thread::sleep(Duration::from_millis(1));
	}
}

/// Join a thread that is only known to finish, failing at the deadline instead of hanging.
fn join_before_deadline<T>(handle: std::thread::JoinHandle<T>, what: &str) -> T {
	let deadline = Instant::now() + Duration::from_secs(30);
	while !handle.is_finished() {
		assert!(Instant::now() < deadline, "{what}");
		std::thread::sleep(Duration::from_millis(1));
	}
	handle.join().expect(what)
}

#[test]
fn a_busy_modseq_lock_fails_and_advances_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let first = next_counter(dir.path(), dir.path()).expect("modseq");
	let _held = lock(dir.path(), dir.path()).expect("holder");

	let error = next_counter(dir.path(), dir.path()).expect_err("busy lock");

	assert!(crate::storage::lock::is_busy(&error), "{error}");
	assert_eq!(read_counter(dir.path(), dir.path()), first);
}
