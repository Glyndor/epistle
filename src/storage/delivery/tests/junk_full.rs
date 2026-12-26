//! A copy a rule keeps in Junk for an account whose mailbox is full is
//! refused as a full mailbox, and the other recipients keep theirs: the
//! submission is accepted, so the sender does not send it again.

use super::base::{directory, message};
use super::*;

/// A copy a rule keeps in Junk for a full account is not answered as a success
/// when the message also has a copy stored elsewhere: the sender would take the
/// answer for both and send nothing again, so the other copy is only temporarily
/// refused, and the sender tries again.
#[test]
fn a_full_junk_copy_beside_a_stored_one_is_a_temporary_failure() {
	let dir = tempfile::tempdir().expect("tempdir");
	let delivery = LocalDelivery::new(dir.path(), directory())
		.expect("delivery")
		.with_quota(1000);
	// Bob's mailbox holds nearly all of his quota.
	let bob_new = dir.path().join("accounts").join("bob").join("new");
	fs::create_dir_all(&bob_new).expect("bob");
	fs::write(bob_new.join("filler.eml"), vec![b'x'; 995]).expect("filler");
	let account = dir.path().join("accounts").join("bob");
	fs::write(account.join("filter.sieve"), "reject \"no\";").expect("filter");
	let mut msg = message(&["alice@example.org", "bob@example.org"]);
	msg.sender_verified = false;

	let answer = delivery.deliver_routed(&msg, None);

	assert!(
		matches!(answer, Err(crate::smtp::sink::SinkError::Unavailable(_))),
		"{answer:?}"
	);
	let alice_new = dir.path().join("accounts").join("alice").join("new");
	assert_eq!(message_files(&alice_new), 1, "alice's copy is stored");
}

/// A mailbox filled after the sender's admission check is refused when the
/// copy is written: the quota is checked again under the account's lock,
/// against what is on disk then.
#[test]
fn a_mailbox_filled_after_the_check_refuses_the_copy_at_delivery() {
	let dir = tempfile::tempdir().expect("tempdir");
	let delivery = LocalDelivery::new(dir.path(), directory())
		.expect("delivery")
		.with_quota(1000);
	let alice_new = dir.path().join("accounts").join("alice").join("new");
	fs::create_dir_all(&alice_new).expect("alice");
	// Another store fills the mailbox once the admission check has passed.
	fs::write(alice_new.join("filler.eml"), vec![b'y'; 995]).expect("filler");

	let refused = delivery.deliver_routed(&message(&["alice@example.org"]), None);

	assert!(
		matches!(refused, Err(crate::smtp::sink::SinkError::MailboxFull(_))),
		"{refused:?}"
	);
	assert_eq!(message_files(&alice_new), 1, "one message file for alice");
}

/// The message files (`.eml`) in `dir`; the sidecars of a message are not counted.
fn message_files(dir: &std::path::Path) -> usize {
	fs::read_dir(dir)
		.expect("message folder")
		.flatten()
		.filter(|entry| entry.path().extension().is_some_and(|ext| ext == "eml"))
		.count()
}

/// A full Junk copy for an unverified sender, with nothing else to store: the
/// answer is a temporary failure, as it was before.
#[test]
fn a_full_junk_copy_alone_is_a_temporary_failure() {
	let dir = tempfile::tempdir().expect("tempdir");
	let delivery = LocalDelivery::new(dir.path(), directory())
		.expect("delivery")
		.with_quota(1000);
	let bob_new = dir.path().join("accounts").join("bob").join("new");
	fs::create_dir_all(&bob_new).expect("bob");
	fs::write(bob_new.join("filler.eml"), vec![b'x'; 995]).expect("filler");
	let account = dir.path().join("accounts").join("bob");
	fs::write(account.join("filter.sieve"), "reject \"no\";").expect("filter");
	let mut msg = message(&["bob@example.org"]);
	msg.sender_verified = false;

	let answer = delivery.deliver_routed(&msg, None);

	assert!(
		matches!(answer, Err(crate::smtp::sink::SinkError::Unavailable(_))),
		"{answer:?}"
	);
}

/// Both recipients reject, and the sender is verified: each reason goes back in
/// a report, nothing is stored, and the answer is a success.
#[test]
fn both_recipients_rejecting_a_verified_sender_is_reported_and_accepted() {
	let dir = tempfile::tempdir().expect("tempdir");
	let delivery = LocalDelivery::new(dir.path(), directory()).expect("delivery");
	for name in ["alice", "bob"] {
		let account = dir.path().join("accounts").join(name);
		fs::create_dir_all(&account).expect("account");
		fs::write(account.join("filter.sieve"), "reject \"no\";").expect("filter");
	}
	let mut msg = message(&["alice@example.org", "bob@example.org"]);
	msg.sender_verified = true;

	let delivered = delivery.deliver_routed(&msg, None).expect("accepted");

	assert!(delivered.over_quota.is_empty());
	assert_eq!(delivered.refused.len(), 2, "{delivered:?}");
	assert!(
		delivered
			.refused
			.iter()
			.all(|r| r.reason.as_deref() == Some("no"))
	);
}

/// A rejected copy for an unverified sender that Junk can take is kept in Junk,
/// and the answer is a success.
#[test]
fn a_rejected_copy_with_room_in_junk_is_accepted() {
	let dir = tempfile::tempdir().expect("tempdir");
	let delivery = LocalDelivery::new(dir.path(), directory())
		.expect("delivery")
		.with_quota(1000);
	let account = dir.path().join("accounts").join("bob");
	fs::create_dir_all(&account).expect("bob");
	fs::write(account.join("filter.sieve"), "reject \"no\";").expect("filter");
	let mut msg = message(&["bob@example.org"]);
	msg.sender_verified = false;

	let delivered = delivery.deliver_routed(&msg, None).expect("accepted");

	assert!(delivered.over_quota.is_empty() && delivered.unanswered.is_empty());
	assert!(delivered.refused.is_empty(), "{delivered:?}");
}
