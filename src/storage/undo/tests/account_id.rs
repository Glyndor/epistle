//! The account identifier kept in a held submission next to the account name.

use super::harness::*;
use crate::directory_store::AccountId;
use crate::smtp::sink::Submission;
use crate::storage::undo::{CancelError, Canceller, Held};

const ON: &str = "[queue.undo_send]\ndelay_secs = 60\n";

fn held_as(account: &str, account_id: Option<AccountId>) -> Held {
	Held {
		id: uuid::Uuid::now_v7(),
		account: account.to_string(),
		account_id,
		accepted_at: 0,
		release_at: u64::MAX / 2,
		message: message(&["bob@example.org"]),
		submission: Submission::default(),
		served: Vec::new(),
		attempts: 0,
	}
}

#[test]
fn the_identifier_is_written_next_to_the_name_and_read_back() {
	let held = held_as("undo-id-alice", Some(AccountId::new()));
	let bytes = held.to_bytes().expect("bytes");
	let text = String::from_utf8_lossy(&bytes);
	assert!(text.contains("\"account\":\"undo-id-alice\""));
	assert!(text.contains(&format!(
		"\"account_id\":\"{}\"",
		held.account_id.expect("id")
	)));
	assert_eq!(Held::from_bytes(&bytes).expect("read"), held);
}

#[test]
fn a_submission_without_an_identifier_keeps_the_old_shape() {
	let held = held_as("undo-id-bare", None);
	let bytes = held.to_bytes().expect("bytes");
	assert!(
		!String::from_utf8_lossy(&bytes).contains("account_id"),
		"an older release reads the file as it always did"
	);
	assert_eq!(Held::from_bytes(&bytes).expect("read"), held);
}

#[test]
fn the_sink_writes_the_identifier_the_account_holds() {
	let rig = rig(ON);
	let id = AccountId::new();
	// The one test that gives this name an identifier, and it never changes.
	// The name is this test's own: the table is shared by every test of the
	// process, and a common name would hand its identifier to the others.
	crate::log_id::set_for_tests("undo-id-sink", id);
	let (queued, release_at) = submit(&rig, "undo-id-sink", &["bob@example.org"]);
	let pending = rig.store.due(release_at).expect("due");
	let pending = pending
		.iter()
		.find(|entry| entry.id == queued)
		.expect("pending");
	let held = rig.store.claim(pending).expect("claim").expect("held");
	assert_eq!(held.account, "undo-id-sink");
	assert_eq!(held.account_id, Some(id));
}

#[test]
fn a_name_that_changed_hands_cannot_cancel_the_earlier_submission() {
	let rig = rig(ON);
	let held = held_as("undo-id-reuse", Some(AccountId::new()));
	rig.store.hold(&held).expect("hold");
	crate::log_id::set_for_tests("undo-id-reuse", AccountId::new());
	let error = rig
		.store
		.cancel(held.id, Canceller::Account("undo-id-reuse"), 0)
		.expect_err("the new owner of the name is not the sender");
	assert!(matches!(error, CancelError::NotFound), "{error:?}");
	rig.store
		.cancel(held.id, Canceller::Operator, 0)
		.expect("the operator still can");
}

#[test]
fn the_account_that_made_it_and_an_unidentified_submission_still_cancel_by_name() {
	let rig = rig(ON);
	let id = AccountId::new();
	crate::log_id::set_for_tests("undo-id-same", id);
	crate::log_id::set_for_tests("undo-id-before", AccountId::new());
	let same = held_as("undo-id-same", Some(id));
	let before = held_as("undo-id-before", None);
	rig.store.hold(&same).expect("hold");
	rig.store.hold(&before).expect("hold");
	rig.store
		.cancel(same.id, Canceller::Account("undo-id-same"), 0)
		.expect("same account");
	rig.store
		.cancel(before.id, Canceller::Account("undo-id-before"), 0)
		.expect("a submission with no identifier belongs to the name");
}

#[test]
fn taking_back_an_account_leaves_what_an_earlier_one_of_the_name_held() {
	let rig = rig(ON);
	let (earlier, present) = (AccountId::new(), AccountId::new());
	let before = held_as("undo-id-take", Some(earlier));
	let now = held_as("undo-id-take", Some(present));
	let legacy = held_as("undo-id-take", None);
	for held in [&before, &now, &legacy] {
		rig.store.hold(held).expect("hold");
	}
	assert_eq!(
		rig.store
			.held_by("undo-id-take", Some(present))
			.expect("held"),
		2,
		"the present account's and the one that predates identifiers"
	);
	let taken = rig
		.store
		.take_back_account("undo-id-take", Some(present))
		.expect("take back");
	assert_eq!((taken.discarded, taken.claimed), (2, 0));
	let left = rig.store.pending().expect("pending");
	assert_eq!(left.len(), 1);
	assert_eq!(left[0].0.id, before.id, "the earlier account's stays");
}

fn queued_envelope_id(rig: &Rig, id: uuid::Uuid) -> Option<AccountId> {
	crate::storage::FsSpool::open(rig.dir.path())
		.expect("spool")
		.load(id)
		.expect("queued")
		.envelope
		.account_id
}

#[test]
fn a_release_queues_under_the_identifier_the_submission_was_held_under() {
	let rig = rig(ON);
	let earlier = AccountId::new();
	crate::log_id::set_for_tests("undo-id-moved", AccountId::new());
	let mut held = held_as("undo-id-moved", Some(earlier));
	held.message = message(&["carol@remote.example"]);
	held.release_at = 10;
	rig.store.hold(&held).expect("hold");
	assert_eq!(rig.releaser.release_due(10).expect("pass").released, 1);
	assert_eq!(queued_envelope_id(&rig, held.id), Some(earlier));
}

#[test]
fn a_submission_held_without_an_identifier_is_not_given_one_when_released() {
	let rig = rig(ON);
	crate::log_id::set_for_tests("undo-id-legacy", AccountId::new());
	let mut held = held_as("undo-id-legacy", None);
	held.message = message(&["carol@remote.example"]);
	held.release_at = 10;
	rig.store.hold(&held).expect("hold");
	assert_eq!(rig.releaser.release_due(10).expect("pass").released, 1);
	assert_eq!(queued_envelope_id(&rig, held.id), None);
}
