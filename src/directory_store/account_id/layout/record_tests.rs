//! What the record of a folder's name may and may not bring about.

use std::path::{Path, PathBuf};

use super::*;
use crate::directory_store::trace::purge;

fn data_dir() -> (tempfile::TempDir, PathBuf) {
	let guard = tempfile::tempdir().expect("tempdir");
	let data = guard.path().canonicalize().expect("canonical");
	std::fs::create_dir_all(data.join("accounts").join(BY_ID)).expect("container");
	std::fs::write(data.join("accounts").join(BY_ID).join(CONTAINER_MARK), "").expect("mark");
	(guard, data)
}

/// Make the folder `leaf` of the container, recording `name`, with one message.
fn folder(data: &Path, leaf: &str, name: &str) -> PathBuf {
	let folder = data.join("accounts").join(BY_ID).join(leaf);
	std::fs::create_dir_all(folder.join("new")).expect("folder");
	std::fs::write(folder.join(NAME_RECORD), format!("{name}\n")).expect("record");
	std::fs::write(folder.join("new").join(message()), "mail").expect("message");
	folder
}

fn message() -> &'static str {
	"018f2f4e-9999-7222-8333-444455556666.eml"
}

fn aside_of(data: &Path, id: AccountId, name: &str) -> PathBuf {
	let leaf = format!("{id}.aside-{}", uuid::Uuid::now_v7());
	folder(data, &leaf, name)
}

#[test]
fn two_folders_that_record_one_name_are_both_kept_and_neither_is_linked() {
	let (_guard, data) = data_dir();
	let first = folder(&data, &AccountId::new().to_string(), "alice");
	let second = folder(&data, &AccountId::new().to_string(), "alice");
	let bob = AccountId::new();
	folder(&data, &bob.to_string(), "bob");
	let at = data.join("accounts/alice");
	let accounts = [
		("alice".to_string(), AccountId::new()),
		("bob".to_string(), bob),
	];

	assert_eq!(relink(&data, &accounts).expect("relink"), 1);
	assert!(std::fs::symlink_metadata(&at).is_err(), "one was picked");
	assert!(data.join("accounts/bob").is_symlink());

	// A folder made under the name meanwhile stays where it is.
	std::fs::create_dir(&at).expect("folder under the name");
	assert_eq!(relink(&data, &accounts).expect("relink"), 0);
	assert!(at.is_dir() && !at.is_symlink());
	for kept in [first, second] {
		assert!(kept.join("new").join(message()).is_file());
	}
}

#[test]
fn purging_a_name_leaves_the_set_aside_folder_of_another() {
	let (_guard, data) = data_dir();
	let alice = aside_of(&data, AccountId::new(), "alice");
	let bob = aside_of(&data, AccountId::new(), "bob");

	purge(&data, "alice").expect("purge");

	assert!(!alice.exists());
	assert!(bob.join("new").join(message()).is_file());
}

#[test]
fn a_set_aside_folder_stays_when_its_name_leads_to_another_identifier() {
	let (_guard, data) = data_dir();
	let now = AccountId::new();
	let account = folder(&data, &now.to_string(), "alice");
	std::fs::remove_file(account.join("new").join(message())).expect("empty inbox");
	std::os::unix::fs::symlink(format!("{BY_ID}/{now}"), data.join("accounts/alice"))
		.expect("link");
	let aside = aside_of(&data, AccountId::new(), "alice");

	aside::redeliver(&data, &mut || false).expect("the start goes on");

	assert!(aside.join("new").join(message()).is_file());
	assert!(!account.join("new").join(message()).exists());
}

#[test]
fn without_a_store_only_the_recorded_identifier_of_a_name_is_linked() {
	let (_guard, data) = data_dir();
	let store = crate::directory_store::AccountStore::open(
		&data,
		vec!["example.org".to_string()],
		std::collections::HashMap::new(),
		Vec::new(),
	)
	.expect("store");
	store
		.add(crate::directory_store::DynamicAccount {
			name: "alice".to_string(),
			addresses: vec!["alice@example.org".to_string()],
			password_hash: "$argon2id$placeholder".to_string(),
			..crate::directory_store::DynamicAccount::default()
		})
		.expect("add");
	let held = store.accounts_with_ids()[0].1;
	folder(&data, &AccountId::new().to_string(), "alice");
	folder(&data, &held.to_string(), "alice");
	folder(&data, &AccountId::new().to_string(), "bob");

	assert_eq!(relink_recorded(&data).expect("relink"), 1);

	assert_eq!(
		linked_id(&data.join("accounts/alice")),
		Some(held.to_string())
	);
	assert!(std::fs::symlink_metadata(data.join("accounts/bob")).is_err());
}
