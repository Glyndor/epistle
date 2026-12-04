//! The acceptance of a submission that was held (the undo window) names the
//! account that submitted it, not the one that holds the name by the time it
//! is released.

use super::base::{message, records, sink, transactional};
use crate::directory_store::AccountId;
use crate::evidence::record::Entry;
use crate::smtp::sink::{MessageSink, Submission, SubmitterId};
use crate::storage::FsSpool;

/// What the acceptance of `id` and the queue entry of `id` say about who
/// submitted it.
fn identified_as(dir: &std::path::Path, id: uuid::Uuid) -> (Option<AccountId>, Option<AccountId>) {
	let accepted = records(dir)
		.into_iter()
		.find_map(|record| match record.entry {
			Entry::Accepted(accepted) if accepted.spool_id == id => Some(accepted.account_id),
			_ => None,
		})
		.expect("the acceptance is on record");
	let spool = FsSpool::open(dir).expect("spool");
	let queued = spool.load(id).expect("queued").envelope.account_id;
	(accepted, queued)
}

fn captured(id: Option<AccountId>) -> Submission {
	Submission {
		account_id: SubmitterId::Captured(id),
		..transactional()
	}
}

#[test]
fn undo_evidence_keeps_captured_account_id() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (split, _) = sink(dir.path());
	let earlier = AccountId::new();
	// The name belongs to another account by the time the message is released.
	crate::log_id::set_for_tests("evidence-captured-now", AccountId::new());
	let id = uuid::Uuid::now_v7();
	split
		.submit(
			message(&["student@example.net"]),
			id,
			"evidence-captured-now",
			&captured(Some(earlier)),
		)
		.expect("accepted");
	assert_eq!(
		identified_as(dir.path(), id),
		(Some(earlier), Some(earlier)),
		"the acceptance and the queue entry name the account that submitted"
	);
}

#[test]
fn undo_evidence_keeps_a_captured_absence_of_account_id() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (split, _) = sink(dir.path());
	crate::log_id::set_for_tests("evidence-captured-none", AccountId::new());
	let id = uuid::Uuid::now_v7();
	split
		.submit(
			message(&["student@example.net"]),
			id,
			"evidence-captured-none",
			&captured(None),
		)
		.expect("accepted");
	assert_eq!(
		identified_as(dir.path(), id),
		(None, None),
		"an account that held no identifier then is not given the current one"
	);
}

#[test]
fn undo_evidence_keeps_captured_account_id_with_local_and_remote_recipients() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (split, _) = sink(dir.path());
	let earlier = AccountId::new();
	crate::log_id::set_for_tests("evidence-captured-mixed", AccountId::new());
	let id = uuid::Uuid::now_v7();
	split
		.submit(
			message(&["notices@example.org", "student@remote.example"]),
			id,
			"evidence-captured-mixed",
			&captured(Some(earlier)),
		)
		.expect("accepted");
	assert_eq!(
		identified_as(dir.path(), id),
		(Some(earlier), Some(earlier)),
		"the acceptance recorded before the delivery names the same account"
	);
}
