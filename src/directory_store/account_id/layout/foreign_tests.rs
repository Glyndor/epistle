//! What a command does, with no server started before it, through a link that
//! leads to the folder of another identifier.

use std::path::{Path, PathBuf};

use super::holder_tests::{add, data_dir, id_of, open, put, reads, stale_link};
use super::*;
use crate::directory_store::removal::{QueuePolicy, remove_account};
use crate::directory_store::trace::purge;
use crate::directory_store::{AccountStore, DynamicAccount};
use crate::util::path_component::{AccountName, BY_ID};

async fn remove(store: &AccountStore, data: &Path) {
	let spool = crate::storage::FsSpool::open(data).expect("spool");
	remove_account(store, &spool, data, "alice", QueuePolicy::Drain, None)
		.await
		.expect("remove");
}

/// `bob`, moved, and holding the message `theirs`: his folder.
fn bob(data: &Path, store: &AccountStore) -> (AccountId, PathBuf) {
	store
		.add(DynamicAccount {
			name: "bob".to_string(),
			addresses: vec!["bob@example.org".to_string()],
			password_hash: "$argon2id$placeholder".to_string(),
			..DynamicAccount::default()
		})
		.expect("add");
	put(&data.join("accounts/bob"), "theirs");
	adopt(data, &store.accounts_with_ids()).expect("move");
	let id = linked_id(&data.join("accounts/bob")).expect("moved");
	let folder = data.join("accounts").join(BY_ID).join(&id);
	let id = store
		.accounts_with_ids()
		.into_iter()
		.find(|(name, _)| name == "bob");
	(id.expect("bob").1, folder)
}

fn gone(path: &Path) -> bool {
	std::fs::symlink_metadata(path).is_err()
}

#[tokio::test]
async fn a_removal_with_no_start_before_keeps_the_former_folder_and_takes_its_own() {
	let (_guard, data) = data_dir();
	let store = open(&data);
	let former = stale_link(&data, &store);
	let own = data
		.join("accounts")
		.join(BY_ID)
		.join(id_of(&store).to_string());
	put(&own, "mine");

	remove(&store, &data).await;

	assert!(
		former.join("new/old.eml").is_file(),
		"mail of the former holder"
	);
	assert!(gone(&own), "the folder of the removed account stayed");
	assert!(gone(&data.join("accounts/alice")), "the link stayed");
}

#[tokio::test]
async fn removing_a_moved_account_deletes_its_folder_and_the_name_starts_empty() {
	let (_guard, data) = data_dir();
	let store = open(&data);
	add(&store).expect("add");
	put(&data.join("accounts/alice"), "old");
	adopt(&data, &store.accounts_with_ids()).expect("move");
	let folder = data
		.join("accounts")
		.join(BY_ID)
		.join(id_of(&store).to_string());
	assert!(folder.join("new/old.eml").is_file(), "moved");

	remove(&store, &data).await;

	assert!(gone(&folder), "the folder stayed");
	assert!(gone(&data.join("accounts/alice")), "the link stayed");
	add(&store).expect("the name again");
	adopt(&data, &store.accounts_with_ids()).expect("start");
	assert!(!reads(&data, "alice", "old"), "mail of the removed account");
}

#[test]
fn purging_the_trace_of_a_name_keeps_the_account_its_link_led_to() {
	let (_guard, data) = data_dir();
	let store = open(&data);
	let (id, folder) = bob(&data, &store);
	link(&data.join("accounts"), "zed", &id.to_string()).expect("stale link");

	purge(&data, "zed").expect("purge");

	assert!(folder.join("new/theirs.eml").is_file(), "mail of bob");
	assert!(gone(&data.join("accounts/zed")), "the link stayed");
}

#[test]
fn giving_the_folders_back_does_not_give_one_to_a_stale_name() {
	let (_guard, data) = data_dir();
	let store = open(&data);
	let (id, _) = bob(&data, &store);
	// Several, so that one of them is listed before the right one.
	for number in 0..6 {
		let name = format!("zed{number}");
		link(&data.join("accounts"), &name, &id.to_string()).expect("stale link");
	}

	give_back(&data).expect("give back");

	assert!(
		data.join("accounts/bob/new/theirs.eml").is_file(),
		"bob's mail"
	);
}

#[test]
fn a_command_does_not_follow_the_link_to_another_identifier() {
	let (_guard, data) = data_dir();
	let store = open(&data);
	stale_link(&data, &store);
	let alice = AccountName::new("alice").expect("name");

	let error = command_root(&data, &alice).expect_err("followed");

	assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
}
