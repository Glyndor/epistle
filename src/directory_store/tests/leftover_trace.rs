//! A new account cannot take a name whose data is still on disk, and the
//! trace goes only when the operator purges it.

use super::base::{dynamic, open_store};
use super::*;

#[test]
fn a_name_with_a_mailbox_left_behind_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::create_dir_all(dir.path().join("accounts").join("bob")).expect("mailbox");
	std::fs::write(dir.path().join("accounts/bob/note"), b"x").expect("message");
	let store = open_store(dir.path());
	let error = store
		.add(dynamic("bob", "bob@example.org"))
		.expect_err("the leftover mailbox must stop the add");
	let text = error.to_string();
	assert!(matches!(error, StoreError::Invalid(_)), "{text}");
	assert!(text.contains("accounts/bob"), "{text}");
	assert!(text.contains("epistle account purge-trace bob"), "{text}");
	assert!(store.dynamic("bob").is_none());
}

#[test]
fn every_kind_of_trace_is_named_and_stops_the_add() {
	let dir = tempfile::tempdir().expect("tempdir");
	let digest = crate::util::path_component::DigestName::of("bob").to_string();
	for relative in [
		"blobs/accounts/bob".to_string(),
		format!("correspondents/{digest}"),
		format!("suppression/accounts/{digest}"),
	] {
		let path = dir.path().join(&relative);
		std::fs::create_dir_all(&path).expect("trace");
		std::fs::write(path.join("marker"), b"x").expect("marker");
		let store = open_store(dir.path());
		let text = store
			.add(dynamic("bob", "bob@example.org"))
			.expect_err("a trace stops the add")
			.to_string();
		assert!(text.contains(&relative), "{relative}: {text}");
		std::fs::remove_dir_all(&path).expect("clear");
	}
}

#[test]
fn a_name_with_no_trace_is_created() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open_store(dir.path());
	store.add(dynamic("bob", "bob@example.org")).expect("add");
	assert!(store.dynamic("bob").is_some());
}

#[test]
fn after_the_purge_the_name_can_be_used_again() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mailbox = dir.path().join("accounts").join("bob").join("new");
	std::fs::create_dir_all(&mailbox).expect("mailbox");
	std::fs::write(mailbox.join("1"), b"mail").expect("message");
	let store = open_store(dir.path());
	store
		.add(dynamic("bob", "bob@example.org"))
		.expect_err("refused while the trace is there");
	let removed = trace::purge(dir.path(), "bob").expect("purge");
	assert_eq!(removed, ["accounts/bob"]);
	store
		.add(dynamic("bob", "bob@example.org"))
		.expect("add after purge");
	assert!(!dir.path().join("accounts").join("bob").exists());
}

#[test]
fn an_existing_account_name_is_a_duplicate_before_it_is_a_trace() {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::create_dir_all(dir.path().join("accounts").join("alice")).expect("mailbox");
	let store = open_store(dir.path());
	let error = store
		.add(dynamic("alice", "other@example.org"))
		.expect_err("alice is a static account");
	assert!(matches!(error, StoreError::Duplicate(_)), "{error}");
}

#[test]
fn directories_with_nothing_in_them_are_not_a_trace() {
	let dir = tempfile::tempdir().expect("tempdir");
	// What removing an account leaves of its mailbox: the folders, no file.
	std::fs::create_dir_all(dir.path().join("accounts/bob/new/sub")).expect("empty tree");
	std::fs::create_dir_all(dir.path().join("blobs/accounts/bob")).expect("empty blobs");
	let store = open_store(dir.path());
	store
		.add(dynamic("bob", "bob@example.org"))
		.expect("empty directories do not stop the add");
}
