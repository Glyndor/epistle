//! The local copy of a released held submission is stored once.

use uuid::Uuid;

use super::base::{directory, message};
use super::*;
use crate::storage::delivery::released::copy_id;

fn inbox(root: &std::path::Path) -> Vec<std::path::PathBuf> {
	fs::read_dir(root.join("accounts").join("alice").join("new"))
		.expect("inbox")
		.map(|entry| entry.expect("entry").path())
		.filter(|path| path.extension().is_some_and(|ext| ext == "eml"))
		.collect()
}

#[test]
fn the_name_depends_on_the_submission_the_account_and_the_mailbox() {
	let held = Uuid::now_v7();
	let id = copy_id(held, "alice", "INBOX");
	assert_eq!(id, copy_id(held, "alice", "INBOX"));
	assert_ne!(id, copy_id(held, "bob", "INBOX"));
	assert_ne!(id, copy_id(held, "alice", "Junk"));
	assert_ne!(id, copy_id(Uuid::now_v7(), "alice", "INBOX"));
	assert_eq!(id.as_bytes()[..6], held.as_bytes()[..6]);
	assert_eq!(id.get_version_num(), 7);
	assert_eq!(id.get_variant(), uuid::Variant::RFC4122);
}

#[test]
fn a_release_done_again_stores_no_second_copy_and_touches_no_flags() {
	let dir = tempfile::tempdir().expect("tempdir");
	let delivery = LocalDelivery::new(dir.path(), directory()).expect("delivery");
	let held = Uuid::now_v7();
	let message = message(&["alice@example.org"]);
	delivery
		.deliver_routed_as(&message, None, Some(held))
		.expect("first");
	let stored = inbox(dir.path());
	let flags = stored[0].with_extension("flags");
	fs::write(&flags, b"[\"Seen\"]").expect("flags");

	delivery
		.deliver_routed_as(&message, None, Some(held))
		.expect("again");
	assert_eq!(inbox(dir.path()), stored);
	assert_eq!(fs::read(&flags).expect("flags"), b"[\"Seen\"]");
}

/// Only the mailbox the delivery goes to is looked at, so a copy its owner
/// moved elsewhere is stored there a second time. After a crash nobody can
/// have moved it while the server was down, and the server releases what it
/// had claimed before it accepts a connection that could move it.
#[test]
fn a_copy_moved_to_another_mailbox_is_not_looked_for_there() {
	let dir = tempfile::tempdir().expect("tempdir");
	let delivery = LocalDelivery::new(dir.path(), directory()).expect("delivery");
	let held = Uuid::now_v7();
	let message = message(&["alice@example.org"]);
	delivery
		.deliver_routed_as(&message, None, Some(held))
		.expect("first");
	let stored = inbox(dir.path()).remove(0);
	let elsewhere = dir.path().join("moved.eml");
	fs::rename(&stored, &elsewhere).expect("move");

	delivery
		.deliver_routed_as(&message, None, Some(held))
		.expect("again");
	assert_eq!(inbox(dir.path()), vec![stored]);
	assert!(elsewhere.is_file());
}

fn inbox_of(root: &std::path::Path, account: &str) -> Vec<std::path::PathBuf> {
	let mut found: Vec<_> = fs::read_dir(root.join("accounts").join(account).join("new"))
		.expect("inbox")
		.map(|entry| entry.expect("entry").path())
		.filter(|path| path.extension().is_some_and(|ext| ext == "eml"))
		.collect();
	found.sort();
	found
}

/// A release done again stores only the copy that is missing; the copy that
/// is there keeps its name and its flags.
#[test]
fn a_release_done_again_stores_only_the_copy_that_is_missing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let delivery = LocalDelivery::new(dir.path(), directory()).expect("delivery");
	let held = Uuid::now_v7();
	let message = message(&["alice@example.org", "bob@example.org"]);
	delivery
		.deliver_routed_as(&message, None, Some(held))
		.expect("first");
	let alice = inbox_of(dir.path(), "alice");
	fs::write(alice[0].with_extension("flags"), b"[\"Seen\"]").expect("flags");
	let bob = inbox_of(dir.path(), "bob");
	fs::remove_file(&bob[0]).expect("bob's copy goes");

	delivery
		.deliver_routed_as(&message, None, Some(held))
		.expect("again");

	assert_eq!(inbox_of(dir.path(), "alice"), alice);
	assert_eq!(
		fs::read(alice[0].with_extension("flags")).expect("flags"),
		b"[\"Seen\"]"
	);
	assert_eq!(inbox_of(dir.path(), "bob").len(), 1);
}

/// The mailbox `inbox` and `INBOX` are the same copy: released to both, the
/// account keeps one file.
#[test]
fn a_mailbox_named_in_another_case_is_the_same_copy() {
	let dir = tempfile::tempdir().expect("tempdir");
	let delivery = LocalDelivery::new(dir.path(), directory()).expect("delivery");
	let held = Uuid::now_v7();
	let message = message(&["alice@example.org"]);
	delivery
		.deliver_routed_as(&message, Some("inbox"), Some(held))
		.expect("first");
	delivery
		.deliver_routed_as(&message, Some("INBOX"), Some(held))
		.expect("again");

	assert_eq!(inbox_of(dir.path(), "alice").len(), 1);
}

/// A copy stored before its account had an identifier is found again once
/// the account has one: the second release stores no second copy.
#[test]
fn a_copy_stored_before_its_account_had_an_identifier_is_found_after_it_has_one() {
	use crate::directory_store::{AccountId, DirectoryHandle};
	use crate::smtp::directory::Directory;

	let dir = tempfile::tempdir().expect("tempdir");
	let directory = DirectoryHandle::new(Directory::new(
		["example.org".to_string()],
		[("zelda@example.org".to_string(), "zelda".to_string())],
	));
	let delivery = LocalDelivery::new(dir.path(), directory).expect("delivery");
	let held = Uuid::now_v7();
	let message = message(&["zelda@example.org"]);
	delivery
		.deliver_routed_as(&message, None, Some(held))
		.expect("first");
	let first = inbox_of(dir.path(), "zelda");

	crate::log_id::set_for_tests("zelda", AccountId::new());
	delivery
		.deliver_routed_as(&message, None, Some(held))
		.expect("again");

	assert_eq!(inbox_of(dir.path(), "zelda"), first);
}
