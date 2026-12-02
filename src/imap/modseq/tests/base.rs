//! The mod-sequence counter of a mailbox only goes up, one step for each caller,
//! however many callers there are at the same moment.

use super::super::{next_counter, read_counter};
use std::collections::HashSet;
use std::sync::{Arc, Barrier};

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
