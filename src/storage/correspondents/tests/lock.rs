//! The lock of one account: a holder past the deadline is busy.

use std::time::{Duration, Instant};

use super::base::open;
use crate::storage::correspondents::CorrespondentStore;

/// A lock another holder keeps past the wait is busy, and the call returns
/// at the wait, not later. The cap then reserves no recipient.
#[test]
fn an_account_lock_held_past_the_wait_is_busy() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store: CorrespondentStore = open(dir.path());
	let path = crate::util::path_component::DigestName::of("alice")
		.lock_in_dir(&store.dir)
		.expect("lock path");
	let _holder = crate::storage::lock::FileLock::acquire(&path).expect("holder");
	let started = Instant::now();
	let error = store
		.lock_account_within("alice", Duration::from_millis(50))
		.expect_err("busy");
	assert!(crate::storage::lock::is_busy(&error));
	assert!(started.elapsed() < Duration::from_secs(5));
	let error = store
		.enforce_new_recipient_cap("alice", &["bob@example.net"], Some(1))
		.expect_err("busy");
	assert!(crate::storage::lock::is_busy(&error));
	assert!(!store.knows("alice", "bob@example.net"));
	assert_eq!(store.new_in_last_day("alice").expect("count"), 0);
}
