//! A release that stopped on the way, and what the next start makes of it.

use std::sync::Arc;

use super::harness::*;
use crate::smtp::sink::MessageSink;
use crate::storage::undo::{CancelError, Canceller, Held, Releaser};
use crate::storage::{FsSpool, SplitDelivery};

const ON: &str = "[queue.undo_send]\ndelay_secs = 60\n";
const BOTH: [&str; 2] = ["bob@example.org", "carol@remote.example"];

fn routing(rig: &Rig) -> Arc<dyn MessageSink> {
	Arc::new(SplitDelivery::new(rig.dir.path(), directory()).expect("routing"))
}

/// The next process: a new releaser on the same data directory, before
/// anything else runs.
fn restart(rig: &Rig) -> Releaser {
	Releaser::new(Arc::clone(&rig.store), routing(rig), style())
}

/// Claim the held submission and run the sink's part of its release.
fn claim_and_hand_to_sink(rig: &Rig, sink: &dyn MessageSink, release_at: u64) -> Held {
	let due = rig.store.due(release_at).expect("due");
	let held = rig.store.claim(&due[0]).expect("claim").expect("held");
	sink.submit_released(
		held.message.clone(),
		held.id,
		&held.account,
		&held.submission,
		&mut Vec::new(),
	)
	.expect("stage and deliver");
	held
}

fn staged_files(rig: &Rig) -> usize {
	std::fs::read_dir(rig.dir.path().join("spool").join("tmp"))
		.expect("tmp")
		.filter(|entry| {
			let name = entry.as_ref().expect("entry").file_name();
			name.to_string_lossy().contains(".staged.")
		})
		.count()
}

fn claimed(rig: &Rig) -> u32 {
	rig.store.held_by("alice", None).expect("count")
}

#[test]
fn a_claim_that_stopped_after_the_local_copy_is_released_again_once() {
	let rig = rig(ON);
	let (id, release_at) = submit(&rig, "alice", &BOTH);
	claim_and_hand_to_sink(&rig, routing(&rig).as_ref(), release_at);
	assert_eq!(inbox_count(rig.dir.path(), "bob"), 1);
	assert!(
		spool_ids(rig.dir.path()).is_empty(),
		"nothing is queued yet"
	);

	let pass = restart(&rig).release_recovered(release_at);
	assert_eq!(pass.released, 1);
	assert_eq!(inbox_count(rig.dir.path(), "bob"), 1);
	assert_eq!(spool_ids(rig.dir.path()), vec![id]);
	assert_eq!((claimed(&rig), staged_files(&rig)), (0, 0));
}

#[test]
fn a_claim_in_handed_is_only_queued_and_recorded() {
	let rig = rig(ON);
	let (id, release_at) = submit(&rig, "alice", &BOTH);
	let held = claim_and_hand_to_sink(&rig, routing(&rig).as_ref(), release_at);
	rig.store.hand_over(&held).expect("hand over");
	// A local copy removed by now stays removed: the sink is not run again.
	std::fs::remove_dir_all(rig.dir.path().join("accounts").join("bob")).expect("remove");

	let refused = rig
		.store
		.cancel(id, Canceller::Operator, 0)
		.expect_err("must refuse");
	assert!(matches!(refused, CancelError::AlreadySent), "{refused:?}");
	assert_eq!(claimed(&rig), 1);

	let pass = restart(&rig).release_recovered(release_at);
	assert_eq!(pass.released, 1);
	assert_eq!(inbox_count(rig.dir.path(), "bob"), 0);
	assert_eq!(spool_ids(rig.dir.path()), vec![id]);
	assert_eq!((claimed(&rig), staged_files(&rig)), (0, 0));
}

#[test]
fn a_claim_in_handed_whose_entry_the_queue_finished_with_is_not_queued_again() {
	let rig = rig(ON);
	let (id, release_at) = submit(&rig, "alice", &BOTH);
	let sink = routing(&rig);
	let held = claim_and_hand_to_sink(&rig, sink.as_ref(), release_at);
	rig.store.hand_over(&held).expect("hand over");
	sink.publish_released(id).expect("publish");
	FsSpool::open(rig.dir.path())
		.expect("spool")
		.remove(id)
		.expect("the queue is done with it");

	assert_eq!(restart(&rig).release_recovered(release_at).released, 1);
	assert!(spool_ids(rig.dir.path()).is_empty());
	assert_eq!(claimed(&rig), 0);
}

#[test]
fn a_staged_entry_with_a_claim_stays_and_one_without_is_removed_at_the_start() {
	let rig = rig(ON);
	let (_, release_at) = submit(&rig, "alice", &BOTH);
	let held = claim_and_hand_to_sink(&rig, routing(&rig).as_ref(), release_at);
	rig.store.hand_over(&held).expect("hand over");
	// An entry staged for a submission nothing holds.
	let orphan = uuid::Uuid::now_v7();
	routing(&rig)
		.submit_released(
			message(&["carol@remote.example"]),
			orphan,
			"alice",
			&held.submission,
			&mut Vec::new(),
		)
		.expect("stage");
	assert_eq!(staged_files(&rig), 4);

	let restarted = restart(&rig);
	assert_eq!(staged_files(&rig), 2, "the claimed entry is kept");
	restarted.release_recovered(release_at);
	assert_eq!(spool_ids(rig.dir.path()), vec![held.id]);
}

#[test]
fn a_submission_that_waits_again_leaves_no_staged_entry() {
	let rig = rig(ON);
	let (id, release_at) = submit(&rig, "alice", &BOTH);
	// A file where the mailbox of bob goes: the local delivery fails for now.
	std::fs::write(rig.dir.path().join("accounts").join("bob"), b"").expect("block");

	let pass = rig.releaser.release_due(release_at).expect("pass");
	assert_eq!(pass.waiting, 1);
	assert!(rig.store.lookup(id).expect("lookup").is_some());
	assert!(spool_ids(rig.dir.path()).is_empty());
	assert_eq!(staged_files(&rig), 0);
}

#[test]
fn a_store_without_a_handed_folder_is_read_as_it_is() {
	let rig = rig(ON);
	let (id, release_at) = submit(&rig, "alice", &BOTH);
	let due = rig.store.due(release_at).expect("due");
	rig.store.claim(&due[0]).expect("claim").expect("held");
	assert!(!rig.dir.path().join("undo").join("handed").exists());
	assert!(rig.store.handed().expect("handed").is_empty());

	assert_eq!(restart(&rig).release_recovered(release_at).released, 1);
	assert_eq!(spool_ids(rig.dir.path()), vec![id]);
}

/// A file in `handed/` that is not a submission is logged and left where it
/// is; the submission that is one is listed.
#[test]
fn a_damaged_file_in_handed_is_left_and_the_others_are_listed() {
	let rig = rig(ON);
	let (id, release_at) = submit(&rig, "alice", &["bob@example.org"]);
	let due = rig.store.due(release_at).expect("due");
	let held = rig.store.claim(&due[0]).expect("claim").expect("held");
	rig.store.hand_over(&held).expect("hand over");
	let damaged = rig.dir.path().join("undo").join("handed").join(format!(
		"{:020}-{}.held",
		1u64,
		uuid::Uuid::now_v7()
	));
	std::fs::write(&damaged, b"").expect("damaged file");

	let handed = rig.store.handed().expect("listing does not fail");

	assert_eq!(handed.len(), 1);
	assert_eq!(handed[0].id, id);
	assert!(damaged.exists(), "the damaged file is left in place");
}

/// A claim that was handed over is not handed over again: the second attempt
/// is refused, and the submission stays listed once.
#[test]
fn a_claim_handed_over_twice_is_refused_the_second_time_and_listed_once() {
	let rig = rig(ON);
	let (id, release_at) = submit(&rig, "alice", &["bob@example.org"]);
	let due = rig.store.due(release_at).expect("due");
	let held = rig.store.claim(&due[0]).expect("claim").expect("held");
	rig.store.hand_over(&held).expect("first hand over");

	let error = rig
		.store
		.hand_over(&held)
		.expect_err("the second hand over is refused");

	assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
	let handed = rig.store.handed().expect("handed");
	assert_eq!(handed.iter().filter(|found| found.id == id).count(), 1);
	assert_eq!(rig.store.claimed_ids().expect("claimed").len(), 1);
}

#[cfg(unix)]
/// A link in place of `undo/handed` is refused, as the other folders refuse
/// one, and nothing is moved through it.
#[test]
fn a_link_in_place_of_the_handed_folder_is_refused() {
	let rig = rig(ON);
	let (_, release_at) = submit(&rig, "alice", &["bob@example.org"]);
	let due = rig.store.due(release_at).expect("due");
	let held = rig.store.claim(&due[0]).expect("claim").expect("held");
	let elsewhere = tempfile::tempdir().expect("elsewhere");
	std::os::unix::fs::symlink(elsewhere.path(), rig.dir.path().join("undo").join("handed"))
		.expect("link");

	let error = rig.store.hand_over(&held).expect_err("a link is refused");

	assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
	assert_eq!(
		std::fs::read_dir(elsewhere.path()).expect("read").count(),
		0,
		"nothing is moved through the link"
	);
	assert_eq!(
		std::fs::read_dir(rig.dir.path().join("undo").join("inflight"))
			.expect("inflight")
			.count(),
		1,
		"the claim stays in inflight"
	);
}
