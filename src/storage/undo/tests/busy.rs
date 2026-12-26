//! A store whose lock another process holds: the start does not wait for it
//! for ever, and the first release pass puts the claims back once it is free.

use std::sync::Arc;
use std::time::{Duration, Instant};

use super::harness::*;
use crate::smtp::sink::MessageSink;
use crate::storage::lock::FileLock;
use crate::storage::undo::{Releaser, UndoStore};
use crate::storage::{MessageCrypto, SplitDelivery};

const ON: &str = "[queue.undo_send]\ndelay_secs = 60\n";
const BOTH: [&str; 2] = ["bob@example.org", "carol@remote.example"];

fn routing(rig: &Rig) -> Arc<dyn MessageSink> {
	Arc::new(SplitDelivery::new(rig.dir.path(), directory()).expect("routing"))
}

#[test]
fn a_claim_left_while_the_store_lock_is_held_elsewhere_is_put_back_by_the_first_pass() {
	let rig = rig(ON);
	let (id, release_at) = submit(&rig, "alice", &BOTH);
	// The claim a process that died left behind: in `inflight/`, nothing handed on.
	let due = rig.store.due(release_at).expect("due");
	let _claimed = rig.store.claim(&due[0]).expect("claim").expect("held");

	let holder = FileLock::try_acquire(&rig.store.lock_path())
		.expect("lock file")
		.expect("the lock is free");
	let store = UndoStore::open(rig.dir.path(), MessageCrypto::disabled())
		.expect("store")
		.with_lock_wait(Duration::from_millis(200));
	let started = Instant::now();
	let releaser = Releaser::new(Arc::new(store), routing(&rig), style());
	assert!(
		started.elapsed() < Duration::from_secs(5),
		"the start waited {:?} for a lock held elsewhere",
		started.elapsed()
	);

	// Still held: the first pass puts nothing back and releases nothing.
	assert_eq!(releaser.release_recovered(release_at).released, 0);
	assert!(spool_ids(rig.dir.path()).is_empty());

	drop(holder);
	assert_eq!(releaser.release_recovered(release_at).released, 1);
	assert_eq!(spool_ids(rig.dir.path()), vec![id]);
	assert_eq!(inbox_count(rig.dir.path(), "bob"), 1);
	assert_eq!(rig.store.held_by("alice", None).expect("count"), 0);
}
