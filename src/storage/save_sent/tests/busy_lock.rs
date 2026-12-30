//! A lock that stays taken ends the save with an error, and nothing is written.

use super::Guard;
use crate::storage::lock::{LOCK_WAIT, lock_file_within};

#[test]
fn the_record_of_sent_ids_is_not_written_without_its_lock() {
	let dir = tempfile::tempdir().expect("tempdir");
	let guard = Guard::open(dir.path(), "busy-recorder").expect("guard");
	// The account directory exists by the time an id is recorded.
	std::fs::create_dir_all(guard.lock_path().parent().expect("parent")).expect("account dir");
	let _held = lock_file_within(&guard.lock_path(), LOCK_WAIT).expect("lock");

	let error = guard.record("<one@example.org>").expect_err("busy");

	assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
	assert!(!guard.path().exists());
}
