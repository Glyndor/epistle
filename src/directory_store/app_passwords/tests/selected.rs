//! A change bound to the app password that was read leaves its replacement
//! as it is.

use super::*;
use crate::config::Protocol;
use crate::directory_store::AccountId;

/// A store holding `phone` of alice, the entry as read, and the entry that
/// took the label afterwards.
fn replaced() -> (
	tempfile::TempDir,
	AppPasswordStore,
	AppPassword,
	AppPassword,
) {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut store = AppPasswordStore::open(dir.path()).expect("open");
	store
		.add("alice", super::base::app_password("phone", "first"))
		.expect("add");
	let seen = store.for_account("alice")[0].clone();
	let mut other = AppPasswordStore::open(dir.path()).expect("open");
	other.remove("alice", "phone").expect("remove");
	other
		.add("alice", super::base::app_password("phone", "second"))
		.expect("add again");
	let now = other.for_account("alice")[0].clone();
	(dir, store, seen, now)
}

fn assert_left(dir: &tempfile::TempDir, expected: &AppPassword) {
	let store = AppPasswordStore::open(dir.path()).expect("reopen");
	let list = store.for_account("alice");
	assert_eq!(list.len(), 1);
	assert_eq!(list[0].label, expected.label);
	assert_eq!(list[0].hash, expected.hash);
	assert_eq!(list[0].protocols, expected.protocols);
}

#[test]
fn a_replaced_app_password_is_not_limited_rotated_renamed_or_removed() {
	let (dir, mut store, seen, now) = replaced();
	let limited = store.set_protocols_read("alice", &seen, Some(vec![Protocol::Imap]));
	assert!(matches!(limited, Err(StoreError::Invalid(_))));
	let rotated = store.rotate_read("alice", &seen, "$argon2id$other".to_string());
	assert!(matches!(rotated, Err(StoreError::Invalid(_))));
	let renamed = store.rename_read("alice", &seen, "tablet");
	assert!(matches!(renamed, Err(StoreError::Invalid(_))));
	let removed = store.remove_read("alice", &seen);
	assert!(matches!(removed, Err(StoreError::Invalid(_))));
	assert_left(&dir, &now);
}

#[test]
fn an_app_password_of_another_holder_is_not_removed() {
	let (dir, mut store, _, now) = replaced();
	let mut seen = now.clone();
	seen.account_id = Some(AccountId::new());
	assert!(store.remove_read("alice", &seen).is_err());
	assert_left(&dir, &now);
}

#[test]
fn the_app_password_that_was_read_is_changed() {
	let (dir, mut store, _, now) = replaced();
	store
		.rename_read("alice", &now, "tablet")
		.expect("rename what was read");
	let renamed = AppPasswordStore::open(dir.path()).expect("reopen");
	let seen = renamed.for_account("alice")[0].clone();
	store
		.remove_read("alice", &seen)
		.expect("remove what was read");
	let left = AppPasswordStore::open(dir.path()).expect("reopen");
	assert!(left.for_account("alice").is_empty());
}
