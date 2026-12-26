//! An append is reported once its name is durable, and the UIDs of many
//! copies come from one opening of the target.

use super::*;
use crate::storage::MessageCrypto;

fn body(n: usize) -> Vec<u8> {
	format!("Subject: m{n}\r\n\r\nbody\r\n").into_bytes()
}

#[test]
fn an_append_is_refused_when_its_directory_cannot_be_synced() {
	let dir = tempfile::tempdir().expect("tempdir");
	FAIL_SYNC.with(|refuse| refuse.set(true));
	let stored = append_dated(
		dir.path(),
		"alice",
		"INBOX",
		&[],
		None,
		&body(0),
		&MessageCrypto::disabled(),
	);
	FAIL_SYNC.with(|refuse| refuse.set(false));
	assert!(
		stored.is_err(),
		"a message whose name is not durable is not reported as stored"
	);
	let kept =
		Snapshot::open(dir.path(), "alice", "INBOX", &MessageCrypto::disabled()).expect("snapshot");
	assert!(kept.is_empty(), "the refused message is taken back");
}

#[test]
fn an_append_is_stored_once_its_directory_is_synced() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = append(
		dir.path(),
		"alice",
		"INBOX",
		&[],
		&body(0),
		&MessageCrypto::disabled(),
	)
	.expect("append");
	let kept =
		Snapshot::open(dir.path(), "alice", "INBOX", &MessageCrypto::disabled()).expect("snapshot");
	assert_eq!(
		kept.messages()
			.map(|message| message.id())
			.collect::<Vec<_>>(),
		vec![id]
	);
}

#[test]
fn the_uids_of_many_copies_come_from_one_opening_of_the_target() {
	let dir = tempfile::tempdir().expect("tempdir");
	let crypto = MessageCrypto::disabled();
	let ids: Vec<Uuid> = (0..40)
		.map(|n| append(dir.path(), "alice", "Archive", &[], &body(n), &crypto).expect("append"))
		.collect();
	let one_by_one: Vec<u32> = ids
		.iter()
		.map(|id| {
			appenduid(dir.path(), "alice", "Archive", *id, &crypto)
				.expect("uid")
				.1
		})
		.collect();

	let reversed: Vec<Uuid> = ids.iter().rev().copied().collect();
	crate::imap::snapshot::OPENED.with(|opened| opened.borrow_mut().clear());
	let (_, uids) = appenduids(dir.path(), "alice", "Archive", &reversed, &crypto).expect("uids");
	let opened = crate::imap::snapshot::OPENED.with(|opened| {
		opened
			.borrow()
			.iter()
			.filter(|name| name.as_str() == "Archive")
			.count()
	});

	assert_eq!(opened, 1, "the target is opened once, not once per message");
	let expected: Vec<u32> = one_by_one.iter().rev().copied().collect();
	assert_eq!(uids, expected, "each UID is mapped to its own message");
}

#[test]
fn the_uids_of_copies_that_are_not_in_the_target_are_not_given() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = append(
		dir.path(),
		"alice",
		"Archive",
		&[],
		&body(0),
		&MessageCrypto::disabled(),
	)
	.expect("append");
	let missing = Uuid::now_v7();
	assert!(
		appenduids(
			dir.path(),
			"alice",
			"Archive",
			&[id, missing],
			&MessageCrypto::disabled()
		)
		.is_none()
	);
}
