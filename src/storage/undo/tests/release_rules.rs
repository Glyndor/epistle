//! The release pass, when the store lock is held elsewhere, when the sink
//! refuses a message for good, and how far a retry waits.

use std::sync::Arc;
use std::time::Duration;

use super::harness::*;
use crate::smtp::sink::{MessageSink, SinkError, Submission};
use crate::storage::lock::FileLock;
use crate::storage::undo::release::retry_delay;
use crate::storage::undo::{Pass, Releaser, UndoStore};
use crate::storage::{MessageCrypto, SplitDelivery};

const ON: &str = "[queue.undo_send]\ndelay_secs = 60\n";

fn routing(rig: &Rig) -> Arc<dyn MessageSink> {
	Arc::new(SplitDelivery::new(rig.dir.path(), directory()).expect("routing"))
}

#[test]
fn the_wait_before_a_retry_doubles_and_stops_at_the_cap() {
	let cases = [(0, 2), (1, 4), (10, 2048), (11, 3600), (40, 3600)];
	for (earlier, wait) in cases {
		assert_eq!(retry_delay(earlier), wait, "after {earlier} failures");
	}
}

/// The store lock held by another process when the releaser is made: the
/// pass claims nothing and answers `Ok`, and the next pass after the lock is
/// free hands the message on.
#[test]
fn a_pass_while_the_store_lock_is_held_elsewhere_claims_nothing() {
	let rig = rig(ON);
	let (_, release_at) = submit(&rig, "alice", &["bob@example.org"]);
	let holder = FileLock::try_acquire(&rig.store.lock_path())
		.expect("lock file")
		.expect("the lock is free");
	let store = UndoStore::open(rig.dir.path(), MessageCrypto::disabled())
		.expect("store")
		.with_lock_wait(Duration::from_millis(200));
	let releaser = Releaser::new(Arc::new(store), routing(&rig), style());

	let pass = releaser
		.release_due(release_at)
		.expect("a pass that cannot lock the store is not an error");
	assert_eq!(pass, Pass::default());
	assert!(rig.store.claimed_ids().expect("claimed").is_empty());
	assert_eq!(rig.store.due(release_at).expect("due").len(), 1);

	drop(holder);
	assert_eq!(releaser.release_due(release_at).expect("pass").released, 1);
	assert_eq!(inbox_count(rig.dir.path(), "bob"), 1);
}

/// The store lock held elsewhere when the claim is made, after the recovery
/// is done: the pass answers `Ok` and leaves the submission where it was.
#[test]
fn a_claim_that_finds_the_store_lock_busy_waits_for_the_next_pass() {
	let rig = rig(ON);
	let (_, release_at) = submit(&rig, "alice", &["bob@example.org"]);
	let store = UndoStore::open(rig.dir.path(), MessageCrypto::disabled())
		.expect("store")
		.with_lock_wait(Duration::from_millis(200));
	let releaser = Releaser::new(Arc::new(store), routing(&rig), style());
	let holder = FileLock::try_acquire(&rig.store.lock_path())
		.expect("lock file")
		.expect("the lock is free");

	let pass = releaser
		.release_due(release_at)
		.expect("a busy store is not an error");
	assert_eq!(pass, Pass::default());
	assert!(rig.store.claimed_ids().expect("claimed").is_empty());
	drop(holder);
	assert_eq!(releaser.release_due(release_at).expect("pass").released, 1);
}

/// A refusal of the message itself at release: the sender is told once, and
/// nothing of the submission is left in any folder of the store.
#[test]
fn a_refusal_of_the_message_at_release_is_told_once_and_leaves_nothing_behind() {
	struct Refusing(Arc<dyn MessageSink>);

	impl MessageSink for Refusing {
		fn deliver(&self, message: crate::smtp::session::AcceptedMessage) -> Result<(), SinkError> {
			self.0.deliver(message)
		}

		fn deliver_report(
			&self,
			message: crate::smtp::session::AcceptedMessage,
		) -> Result<(), SinkError> {
			self.0.deliver_report(message)
		}

		fn submit(
			&self,
			message: crate::smtp::session::AcceptedMessage,
			queue_id: uuid::Uuid,
			account: &str,
			submission: &Submission,
		) -> Result<(), SinkError> {
			self.0.submit(message, queue_id, account, submission)
		}

		fn submit_released(
			&self,
			_message: crate::smtp::session::AcceptedMessage,
			_queue_id: uuid::Uuid,
			_account: &str,
			_submission: &Submission,
			_served: &mut Vec<String>,
		) -> Result<(), SinkError> {
			Err(SinkError::MailboxFull("bob@example.org".to_string()))
		}
	}

	let rig = rig(ON);
	let (id, release_at) = submit(&rig, "alice", &["bob@example.org"]);
	let releaser = Releaser::new(
		Arc::clone(&rig.store),
		Arc::new(Refusing(routing(&rig))),
		style(),
	);

	let pass = releaser.release_due(release_at).expect("pass");

	assert_eq!(pass.refused, 1);
	assert!(rig.store.lookup(id).expect("lookup").is_none());
	assert!(rig.store.claimed_ids().expect("claimed").is_empty());
	assert!(rig.store.due(u64::MAX).expect("due").is_empty());
	assert_eq!(inbox_count(rig.dir.path(), "bob"), 0);
	let notices = inbox_count(rig.dir.path(), "alice") + spool_ids(rig.dir.path()).len();
	assert_eq!(notices, 1, "the sender is told once");
}

/// Give the held submission `id` a count of attempts that does not parse.
fn break_entry(dir: &std::path::Path, id: uuid::Uuid) {
	let mut folders = vec![dir.to_path_buf()];
	while let Some(folder) = folders.pop() {
		for entry in std::fs::read_dir(folder).expect("folder").flatten() {
			let path = entry.path();
			if path.is_dir() {
				folders.push(path);
				continue;
			}
			if !path.to_string_lossy().contains(&id.to_string()) {
				continue;
			}
			let bytes = std::fs::read(&path).expect("entry");
			let length = u32::from_be_bytes(bytes[..4].try_into().expect("length")) as usize;
			let (meta, data) = bytes[4..].split_at(length);
			let meta = String::from_utf8(meta.to_vec()).expect("metadata");
			assert!(meta.contains("\"attempts\":0"), "{meta}");
			let meta = meta.replace("\"attempts\":0", "\"attempts\":-1");
			let mut broken = u32::try_from(meta.len())
				.expect("length")
				.to_be_bytes()
				.to_vec();
			broken.extend_from_slice(meta.as_bytes());
			broken.extend_from_slice(data);
			std::fs::write(&path, broken).expect("broken entry");
			return;
		}
	}
	panic!("no entry of {id}");
}

#[test]
fn an_entry_that_cannot_be_read_does_not_hold_back_the_others() {
	let rig = rig(ON);
	let (first, _) = submit(&rig, "alice", &["bob@example.org"]);
	let (_, release_at) = submit(&rig, "alice", &["bob@example.org"]);
	break_entry(rig.dir.path(), first);

	let pass = rig
		.releaser
		.release_due(release_at)
		.expect("one bad entry is not the failure of the pass");

	assert_eq!(pass.released, 1);
	assert_eq!(inbox_count(rig.dir.path(), "bob"), 1);
}
