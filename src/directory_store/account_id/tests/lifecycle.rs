//! An identifier at the two ends of a dynamic account's life.

use std::os::unix::fs::PermissionsExt;

use super::fixtures::{dynamic, make_directory, marker_text, open, registry, retired, with_bob};
use crate::directory_store::account_id::registry::Source;
use crate::directory_store::{AccountId, StoreError};

#[test]
fn an_account_is_added_with_matching_row_marker_and_registry_entry() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, id) = with_bob(dir.path());

	assert_eq!(store.dynamic("bob").expect("bob").id, Some(id));
	assert_eq!(marker_text(dir.path(), "bob"), format!("{id}\n"));
	let entry = registry(dir.path());
	let entry = entry.live(Source::Dynamic, "bob").expect("registry entry");
	assert_eq!(entry.id, id);
	assert!(!entry.created_at.is_empty());
	let file = std::fs::read_to_string(dir.path().join("accounts.toml")).expect("accounts.toml");
	assert!(file.contains(&format!("id = \"{id}\"")), "{file}");

	let marker = dir.path().join("accounts/bob/account.id");
	let mode = std::fs::metadata(&marker)
		.expect("marker")
		.permissions()
		.mode();
	assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn the_caller_cannot_choose_the_identifier() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path(), &[]);
	let chosen = AccountId::new();
	store
		.add(crate::directory_store::DynamicAccount {
			id: Some(chosen),
			..dynamic("bob")
		})
		.expect("add");
	assert_ne!(store.account_id("bob"), Some(chosen));
	assert!(store.account_id("bob").is_some());
}

#[test]
fn a_refused_add_leaves_no_identifier_behind() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path(), &["alice"]);
	let refused = store.add(dynamic("alice"));
	assert!(
		matches!(refused, Err(StoreError::Duplicate(_))),
		"{refused:?}"
	);
	assert!(!dir.path().join("accounts/alice").exists());
	assert!(registry(dir.path()).accounts.is_empty());
}

#[test]
fn removing_and_adding_the_same_name_gives_a_different_identifier() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, first) = with_bob(dir.path());
	store.remove("bob").expect("remove");
	assert!(retired(dir.path(), first));
	assert!(registry(dir.path()).live(Source::Dynamic, "bob").is_none());

	// `remove` leaves the directory, and with it the old marker, in place.
	assert_eq!(marker_text(dir.path(), "bob"), format!("{first}\n"));
	store.add(dynamic("bob")).expect("add again");
	let second = store.account_id("bob").expect("second identifier");
	assert_ne!(first, second);
	assert_eq!(marker_text(dir.path(), "bob"), format!("{second}\n"));
	let tombstones = registry(dir.path()).tombstones;
	assert_eq!(
		tombstones.iter().filter(|stone| stone.id == first).count(),
		1
	);
	assert!(!retired(dir.path(), second));
}

#[test]
fn a_leftover_registry_entry_is_retired_when_the_name_is_taken_again() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, first) = with_bob(dir.path());
	drop(store);
	// An older release removed the account and its directory but not the
	// registry entry.
	std::fs::write(dir.path().join("accounts.toml"), "").expect("empty the file");
	std::fs::remove_dir_all(dir.path().join("accounts/bob")).expect("remove directory");
	let store = open(dir.path(), &[]);
	store.add(dynamic("bob")).expect("add again");
	assert_ne!(store.account_id("bob"), Some(first));
	assert!(retired(dir.path(), first));
}

#[test]
fn a_link_in_place_of_the_marker_is_replaced_not_followed() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path(), &[]);
	let home = dir.path().join("accounts/bob");
	std::fs::create_dir_all(&home).expect("account directory");
	let target = dir.path().join("elsewhere");
	std::fs::write(&target, "keep").expect("target");
	std::os::unix::fs::symlink(&target, home.join("account.id")).expect("link");

	store.add(dynamic("bob")).expect("add");
	assert_eq!(std::fs::read_to_string(&target).expect("target"), "keep");
	let id = store.account_id("bob").expect("id");
	assert_eq!(marker_text(dir.path(), "bob"), format!("{id}\n"));
	assert!(
		!std::fs::symlink_metadata(home.join("account.id"))
			.expect("meta")
			.is_symlink()
	);
}

#[test]
fn a_replacement_keeps_the_identifier_of_the_account() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, id) = with_bob(dir.path());
	store
		.replace_account("bob", dynamic("bob"), None)
		.expect("replace");
	assert_eq!(store.account_id("bob"), Some(id));
}

#[test]
fn a_registry_that_cannot_be_read_refuses_the_add() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path(), &[]);
	std::fs::write(dir.path().join("account-ids.toml"), "not toml [[").expect("corrupt");
	let refused = store.add(dynamic("bob"));
	assert!(matches!(refused, Err(StoreError::Io(_))), "{refused:?}");
	assert!(store.dynamic("bob").is_none());
	assert!(!dir.path().join("accounts/bob").exists());
}

#[test]
fn creating_an_account_does_not_make_its_mailbox_directory() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path(), &[]);
	store.add(dynamic("bob")).expect("add");
	let id = store.account_id("bob").expect("identifier");
	assert!(!dir.path().join("accounts/bob").exists());
	assert_eq!(
		registry(dir.path())
			.live(Source::Dynamic, "bob")
			.map(|e| e.id),
		Some(id)
	);
}

#[test]
fn an_account_is_created_when_there_is_no_directory_to_hold_a_marker() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path(), &[]);
	// A file where the account directory would be: no marker can go there.
	std::fs::create_dir_all(dir.path().join("accounts")).expect("accounts");
	std::fs::write(dir.path().join("accounts/bob"), "not a directory").expect("file");
	store
		.add(dynamic("bob"))
		.expect("the account is created anyway");
	assert!(store.account_id("bob").is_some());
}

#[test]
fn a_directory_that_appears_later_gets_its_marker_at_the_next_start() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path(), &[]);
	store.add(dynamic("bob")).expect("add");
	let id = store.account_id("bob").expect("identifier");
	make_directory(dir.path(), "bob");
	let summary = store.assign_account_ids().expect("assign");
	assert_eq!((summary.markers, summary.replaced), (1, 0));
	assert_eq!(store.account_id("bob"), Some(id));
	assert_eq!(marker_text(dir.path(), "bob"), format!("{id}\n"));
}
