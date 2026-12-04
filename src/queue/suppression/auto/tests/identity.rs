//! Whose the sender's list and the bounce counts are. The list is named by the
//! sender's address and belongs to the address: it is never tagged, never set
//! aside and read whoever holds the account name. The bounce counts are the
//! account's that sent the mail.

use std::time::Duration;

use super::base::{DAY, NOW, TARGET, list, rules};
use super::*;
use crate::directory_store::{AccountId, account_folder};
use crate::queue::suppression::tests::id::{archived, register, tag};

const SENDER: &str = "alice@a.example";

#[test]
fn a_bounce_of_an_account_does_not_tag_the_list_of_the_sender() {
	let (dir, list) = list();
	register(dir.path(), "alice", AccountId::new());
	list.record_bounce_as(&Rules::default(), Some("alice"), SENDER, TARGET, "550", NOW)
		.expect("record");
	assert_eq!(tag(&list, SENDER), None, "the list is the address's");
	assert_eq!(
		tag(&list, "alice"),
		None,
		"the folder of the name is not it"
	);
	assert!(list.is_blocked(SENDER, TARGET, NOW));
}

#[test]
fn without_an_account_nothing_is_tagged() {
	let (dir, list) = list();
	register(dir.path(), "alice", AccountId::new());
	list.record_bounce(&Rules::default(), SENDER, TARGET, "550", NOW)
		.expect("record");
	assert_eq!(tag(&list, SENDER), None);
	assert!(list.is_blocked(SENDER, TARGET, NOW));
}

#[test]
fn a_new_owner_of_the_name_leaves_the_list_of_the_sender_where_it_is() {
	let (dir, list) = list();
	register(dir.path(), "alice", AccountId::new());
	list.record_bounce_as(&Rules::default(), Some("alice"), SENDER, TARGET, "550", NOW)
		.expect("record");
	register(dir.path(), "alice", AccountId::new());
	assert!(list.is_blocked(SENDER, TARGET, NOW), "still blocking");

	list.record_bounce_as(
		&Rules::default(),
		Some("alice"),
		SENDER,
		"other@remote.example",
		"550",
		NOW,
	)
	.expect("record");
	assert_eq!(archived(dir.path()), 0, "nothing is set aside");
	assert_eq!(tag(&list, SENDER), None);
	assert!(list.is_blocked(SENDER, TARGET, NOW), "the old entry stays");
	assert!(list.is_blocked(SENDER, "other@remote.example", NOW));
}

#[test]
fn the_list_of_a_sender_blocks_that_sender_and_no_other() {
	let (dir, list) = list();
	register(dir.path(), "alice", AccountId::new());
	list.record_bounce_as(&Rules::default(), Some("alice"), SENDER, TARGET, "550", NOW)
		.expect("record");
	assert!(list.is_blocked(SENDER, TARGET, NOW));
	assert!(!list.is_blocked("bob@b.example", TARGET, NOW));
	list.record_bounce_as(
		&Rules::default(),
		Some("bob"),
		"bob@b.example",
		"other@remote.example",
		"550",
		NOW,
	)
	.expect("record");
	assert!(list.is_blocked("bob@b.example", "other@remote.example", NOW));
	assert!(!list.is_blocked(SENDER, "other@remote.example", NOW));
}

#[test]
fn the_bounce_counts_of_a_previous_owner_do_not_count() {
	let (dir, list) = list();
	let rules = rules("suppression_threshold = 2\n");
	let previous = AccountId::new();
	register(dir.path(), "alice", previous);
	assert!(
		!list
			.record_bounce_as(&rules, Some("alice"), SENDER, TARGET, "550", NOW)
			.expect("record")
	);
	assert_eq!(
		std::fs::read_to_string(pending_tag(&list)).expect("tag"),
		format!("{previous}\n")
	);

	let successor = AccountId::new();
	register(dir.path(), "alice", successor);
	assert!(
		!list
			.record_bounce_as(&rules, Some("alice"), SENDER, TARGET, "550", NOW)
			.expect("record"),
		"the first bounce of the new owner is the first"
	);
	assert_eq!(archived(dir.path()), 2, "the counts and their tag are kept");
	assert!(
		list.record_bounce_as(&rules, Some("alice"), SENDER, TARGET, "550", NOW)
			.expect("record")
	);
	assert!(list.is_blocked(SENDER, TARGET, NOW));
}

#[test]
fn a_tag_of_the_counts_that_cannot_be_read_stops_the_bounce_and_is_left_alone() {
	let (dir, list) = list();
	let rules = rules("suppression_threshold = 2\n");
	register(dir.path(), "alice", AccountId::new());
	list.record_bounce_as(&rules, Some("alice"), SENDER, TARGET, "550", NOW)
		.expect("record");
	let counts_tag = pending_tag(&list);
	std::fs::write(&counts_tag, "not-an-id\n").expect("tag");
	assert!(
		list.record_bounce_as(&rules, Some("alice"), SENDER, TARGET, "550", NOW)
			.is_err()
	);
	assert_eq!(
		std::fs::read_to_string(&counts_tag).expect("tag"),
		"not-an-id\n"
	);
	assert_eq!(
		std::fs::read_dir(list.pending_dir(SENDER))
			.expect("counts")
			.count(),
		1,
		"the count was not added to"
	);
	assert!(!list.account_dir(SENDER).exists(), "no list was written");
}

#[test]
fn the_sweep_removes_the_tag_of_counts_it_removes() {
	let (dir, list) = list();
	let rules = rules("suppression_threshold = 2\nsuppression_days = 10\n");
	register(dir.path(), "alice", AccountId::new());
	list.record_bounce_as(&rules, Some("alice"), SENDER, TARGET, "550", NOW)
		.expect("record");
	assert!(pending_tag(&list).exists());
	list.sweep_expired(&rules, NOW + 20 * DAY, 100);
	assert_eq!(
		std::fs::read_dir(dir.path().join("suppression/pending"))
			.expect("pending")
			.count(),
		0,
		"the counts and their tag are gone"
	);
}

#[test]
fn the_sweep_waits_for_the_lock_of_the_folder_it_sweeps() {
	let (_dir, list) = list();
	let rules = rules("suppression_days = 10\n");
	list.record_bounce(&rules, SENDER, TARGET, "550", NOW)
		.expect("record");
	let entry = list.account_dir(SENDER).join(digest_name(TARGET));
	assert!(entry.exists());
	let held = account_folder::lock(&list.account_dir(SENDER)).expect("lock");
	let swept = std::thread::scope(|scope| {
		let sweep = scope.spawn(|| list.sweep_expired(&rules, NOW + 20 * DAY, 100));
		std::thread::sleep(Duration::from_millis(50));
		assert!(entry.exists(), "the folder is held by a writer");
		drop(held);
		sweep.join().expect("sweep")
	});
	assert!(swept >= 1);
	assert!(!entry.exists());
}

/// The tag beside the folder of the bounce counts of `SENDER`.
fn pending_tag(list: &SuppressionList) -> std::path::PathBuf {
	let mut name = list.pending_dir(SENDER).into_os_string();
	name.push(".account-id");
	std::path::PathBuf::from(name)
}
