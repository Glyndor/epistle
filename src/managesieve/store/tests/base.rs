//! Tests for the ManageSieve script store.

use super::*;

fn store(dir: &std::path::Path) -> ScriptStore {
	ScriptStore::new(dir, "alice")
}

const SCRIPT: &str = "keep;\r\n";

#[test]
fn put_get_list_roundtrip() {
	let dir = tempfile::tempdir().expect("tempdir");
	let s = store(dir.path());
	assert!(s.list().expect("list").is_empty());
	s.put("work", SCRIPT).expect("put");
	assert_eq!(s.get("work").expect("get"), SCRIPT);
	let list = s.list().expect("list");
	assert_eq!(list.len(), 1);
	assert_eq!(list[0].name, "work");
	assert!(!list[0].active);
}

#[test]
fn put_with_the_gate_closed_creates_no_folder() {
	let dir = tempfile::tempdir().expect("tempdir");
	let s = store(dir.path()).only_while(|| false);
	assert_eq!(s.put("work", SCRIPT), Err(StoreError::Io));
	assert!(!dir.path().join("alice").exists());
}

#[test]
fn get_returns_nothing_when_the_gate_closes_after_opening() {
	use std::sync::atomic::{AtomicUsize, Ordering};
	let dir = tempfile::tempdir().expect("tempdir");
	store(dir.path()).put("work", SCRIPT).expect("put");
	let asked = AtomicUsize::new(0);
	let s = store(dir.path()).only_while(move || asked.fetch_add(1, Ordering::SeqCst) == 0);
	assert_eq!(s.get("work"), Err(StoreError::Io));
}

#[test]
fn get_of_a_missing_name_with_the_gate_closed_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let s = store(dir.path()).only_while(|| false);
	assert_eq!(s.get("missing"), Err(StoreError::Io));
}

#[test]
fn invalid_script_is_rejected() {
	let dir = tempfile::tempdir().expect("tempdir");
	let s = store(dir.path());
	let result = s.put("bad", "if if if");
	assert!(matches!(result, Err(StoreError::InvalidScript(_))));
	// Nothing was stored.
	assert!(matches!(s.get("bad"), Err(StoreError::NoSuchScript)));
}

#[test]
fn mailbox_features_without_require_mailbox_are_rejected() {
	let dir = tempfile::tempdir().expect("tempdir");
	let s = store(dir.path());
	// `mailboxexists` requires the `mailbox` extension; a script that
	// uses it without `require "mailbox"` is malformed (RFC 5490 §3.1,
	// RFC 5228 §3.3) and is refused at upload.
	for script in [
		"if mailboxexists \"Junk\" { fileinto \"Junk\"; }",
		"fileinto :create \"Junk\";",
	] {
		let err = s
			.put("mailbox", script)
			.expect_err("script using mailbox features without require must be rejected");
		assert!(
			matches!(err, StoreError::InvalidScript(_)),
			"expected InvalidScript for {script:?}, got {err:?}"
		);
	}
}

#[test]
fn mailbox_features_with_require_mailbox_are_accepted() {
	let dir = tempfile::tempdir().expect("tempdir");
	let s = store(dir.path());
	for script in [
		"require \"mailbox\"; if mailboxexists \"Junk\" { fileinto \"Junk\"; }",
		"require [\"fileinto\", \"mailbox\"]; fileinto :create \"Junk\";",
	] {
		s.put("mailbox", script).unwrap_or_else(|err| {
			panic!("script with require \"mailbox\" must validate, got {err:?} for {script:?}")
		});
	}
}

#[test]
fn fileinto_without_create_keeps_working() {
	// The `mailbox` extension adds mailboxexists and `:create`; the plain
	// `fileinto` (RFC 5228) keeps its existing semantics and does not
	// require `require "mailbox"`.
	let dir = tempfile::tempdir().expect("tempdir");
	let s = store(dir.path());
	s.put("plain", "fileinto \"Junk\";")
		.expect("plain fileinto validates");
}

#[test]
fn rejects_path_traversal_names() {
	let dir = tempfile::tempdir().expect("tempdir");
	let s = store(dir.path());
	for name in ["", "..", ".", "a/b", "a\\b", "x\ny"] {
		assert_eq!(
			s.put(name, SCRIPT),
			Err(StoreError::InvalidName),
			"{name:?}"
		);
	}
}

#[test]
fn set_active_mirrors_to_filter_and_lists_active() {
	let dir = tempfile::tempdir().expect("tempdir");
	let s = store(dir.path());
	s.put("work", SCRIPT).expect("put");
	s.set_active(Some("work")).expect("activate");
	assert_eq!(s.active_name().as_deref(), Some("work"));
	// The live filter the delivery path reads is updated.
	let live = std::fs::read_to_string(dir.path().join("alice").join("filter.sieve"))
		.expect("filter.sieve");
	assert_eq!(live, SCRIPT);
	assert!(s.list().expect("list")[0].active);
}

#[test]
fn activating_missing_script_fails() {
	let dir = tempfile::tempdir().expect("tempdir");
	let s = store(dir.path());
	assert_eq!(s.set_active(Some("nope")), Err(StoreError::NoSuchScript));
}

#[test]
fn deactivate_removes_live_filter() {
	let dir = tempfile::tempdir().expect("tempdir");
	let s = store(dir.path());
	s.put("work", SCRIPT).expect("put");
	s.set_active(Some("work")).expect("activate");
	s.set_active(None).expect("deactivate");
	assert!(s.active_name().is_none());
	assert!(!dir.path().join("alice").join("filter.sieve").exists());
}

#[test]
fn cannot_delete_active_script() {
	let dir = tempfile::tempdir().expect("tempdir");
	let s = store(dir.path());
	s.put("work", SCRIPT).expect("put");
	s.set_active(Some("work")).expect("activate");
	assert_eq!(s.delete("work"), Err(StoreError::ActiveScript));
	// A non-active script deletes fine.
	s.put("draft", SCRIPT).expect("put");
	s.delete("draft").expect("delete");
	assert!(matches!(s.get("draft"), Err(StoreError::NoSuchScript)));
}

#[test]
fn delete_missing_script_fails() {
	let dir = tempfile::tempdir().expect("tempdir");
	let s = store(dir.path());
	assert_eq!(s.delete("ghost"), Err(StoreError::NoSuchScript));
}

#[test]
fn put_updates_live_copy_when_active() {
	let dir = tempfile::tempdir().expect("tempdir");
	let s = store(dir.path());
	s.put("work", "keep;\r\n").expect("put");
	s.set_active(Some("work")).expect("activate");
	s.put("work", "discard;\r\n").expect("re-put");
	let live = std::fs::read_to_string(dir.path().join("alice").join("filter.sieve"))
		.expect("filter.sieve");
	assert_eq!(live, "discard;\r\n");
}

#[test]
fn rename_moves_script_and_active_marker() {
	let dir = tempfile::tempdir().expect("tempdir");
	let s = store(dir.path());
	s.put("work", SCRIPT).expect("put");
	s.set_active(Some("work")).expect("activate");
	s.rename("work", "main").expect("rename");
	assert_eq!(s.active_name().as_deref(), Some("main"));
	assert!(matches!(s.get("work"), Err(StoreError::NoSuchScript)));
	assert_eq!(s.get("main").expect("get"), SCRIPT);
}

#[test]
fn rename_rejects_existing_target_and_missing_source() {
	let dir = tempfile::tempdir().expect("tempdir");
	let s = store(dir.path());
	s.put("a", SCRIPT).expect("put a");
	s.put("b", SCRIPT).expect("put b");
	assert_eq!(s.rename("a", "b"), Err(StoreError::AlreadyExists));
	assert_eq!(s.rename("ghost", "c"), Err(StoreError::NoSuchScript));
}

#[test]
fn an_account_that_is_not_one_plain_name_has_no_store() {
	let outer = tempfile::tempdir().expect("tempdir");
	let root = outer.path().join("accounts");
	std::fs::create_dir_all(&root).expect("accounts");
	for (case, account) in ["../evil", "..", "a/b", ""].into_iter().enumerate() {
		let s = ScriptStore::new(&root, account);
		assert_eq!(s.put("work", SCRIPT), Err(StoreError::Io), "case {case}");
		assert!(matches!(s.list(), Err(StoreError::Io)));
		assert_eq!(s.set_active(None), Err(StoreError::Io));
	}
	assert_eq!(
		std::fs::read_dir(outer.path()).expect("read_dir").count(),
		1,
		"nothing was created next to accounts/"
	);
	assert_eq!(std::fs::read_dir(&root).expect("read_dir").count(), 0);
}

#[cfg(unix)]
#[test]
fn an_accounts_directory_replaced_by_a_link_after_opening_is_refused() {
	let data = tempfile::tempdir().expect("tempdir");
	let outside = tempfile::tempdir().expect("outside");
	let sieve = outside.path().join("alice").join("sieve");
	std::fs::create_dir_all(&sieve).expect("mkdir");
	std::fs::write(sieve.join("theirs.sieve"), SCRIPT).expect("script");
	let s = ScriptStore::in_data_dir(data.path(), "alice");
	s.put("mine", SCRIPT).expect("put");
	std::fs::rename(
		data.path().join("accounts"),
		data.path().join("accounts-moved"),
	)
	.expect("mv");
	std::os::unix::fs::symlink(outside.path(), data.path().join("accounts")).expect("link");
	assert!(
		s.list().is_err(),
		"scripts behind a linked accounts dir are not listed"
	);
}
