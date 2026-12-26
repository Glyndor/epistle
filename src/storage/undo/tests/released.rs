//! The record of a released submission: the name of the account that made
//! it, and in a file beside it the identifier that account held.

use super::harness::*;
use crate::directory_store::AccountId;
use crate::smtp::sink::Submission;
use crate::storage::undo::{CancelError, Canceller, Held, RELEASED_KEPT_SECS};

const ON: &str = "[queue.undo_send]\ndelay_secs = 60\n";

/// Hold a submission of `account` and mark it released, as the releaser does.
fn released(rig: &Rig, account: &str, account_id: Option<AccountId>) -> uuid::Uuid {
	let held = Held {
		id: uuid::Uuid::now_v7(),
		account: account.to_string(),
		account_id,
		accepted_at: 0,
		release_at: 10,
		message: message(&["carol@remote.example"]),
		submission: Submission::default(),
		served: Vec::new(),
		attempts: 0,
	};
	rig.store.hold(&held).expect("hold");
	let pending = rig.store.due(10).expect("due").remove(0);
	let claimed = rig.store.claim(&pending).expect("claim").expect("held");
	rig.store.finish(&claimed, 10).expect("finish");
	held.id
}

fn files_in_released(rig: &Rig) -> usize {
	std::fs::read_dir(rig.dir.path().join("undo").join("released"))
		.expect("released")
		.count()
}

#[test]
fn the_record_keeps_the_name_and_the_identifier_beside_it() {
	let rig = rig(ON);
	let id = AccountId::new();
	let sent = released(&rig, "undo-rel-a", Some(id));
	assert_eq!(
		rig.store.released_holder(sent).expect("read"),
		Some(("undo-rel-a".to_string(), Some(id)))
	);
	assert_eq!(files_in_released(&rig), 2, "the record and its identifier");
}

#[test]
fn an_account_without_an_identifier_leaves_the_record_as_an_older_release_wrote_it() {
	let rig = rig(ON);
	let sent = released(&rig, "undo-rel-bare", None);
	assert_eq!(
		rig.store.released_holder(sent).expect("read"),
		Some(("undo-rel-bare".to_string(), None))
	);
	assert_eq!(files_in_released(&rig), 1);
}

#[test]
fn a_name_that_changed_hands_is_told_no_such_submission() {
	let rig = rig(ON);
	let id = AccountId::new();
	crate::log_id::set_for_tests("undo-rel-same", id);
	crate::log_id::set_for_tests("undo-rel-moved", AccountId::new());
	let mine = released(&rig, "undo-rel-same", Some(id));
	let earlier = released(&rig, "undo-rel-moved", Some(AccountId::new()));
	let error = rig
		.store
		.cancel(mine, Canceller::Account("undo-rel-same"), 0)
		.expect_err("already handed on");
	assert!(matches!(error, CancelError::AlreadySent), "{error:?}");
	let error = rig
		.store
		.cancel(earlier, Canceller::Account("undo-rel-moved"), 0)
		.expect_err("not the sender");
	assert!(matches!(error, CancelError::NotFound), "{error:?}");
	let error = rig
		.store
		.cancel(earlier, Canceller::Operator, 0)
		.expect_err("the operator may ask");
	assert!(matches!(error, CancelError::AlreadySent), "{error:?}");
}

#[test]
fn the_identifier_goes_with_the_record_when_it_is_forgotten() {
	let rig = rig(ON);
	released(&rig, "undo-rel-old", Some(AccountId::new()));
	rig.store.prune(10 + RELEASED_KEPT_SECS).expect("prune");
	assert_eq!(files_in_released(&rig), 2, "kept for the whole day");
	rig.store.prune(11 + RELEASED_KEPT_SECS).expect("prune");
	assert_eq!(files_in_released(&rig), 0);
}
