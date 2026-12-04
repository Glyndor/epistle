//! The pass `serve` runs at startup: which identifier an account ends up
//! with when the copies agree, disagree or are missing.

use super::fixtures::{
	dynamic, make_directory, marker_text, open, registry, retired, with_bob, write_marker,
};
use crate::directory_store::account_id::registry::Source;
use crate::directory_store::{AccountId, AppPasswordStore};

/// A row from before the identifier existed.
const OLD_ROW: &str = "[[accounts]]\nname = \"bob\"\naddresses = [\"bob@example.org\"]\npassword_hash = \"$argon2id$stub\"\n";

#[test]
fn an_account_from_before_the_identifier_gets_its_first_one() {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::write(dir.path().join("accounts.toml"), OLD_ROW).expect("old file");
	make_directory(dir.path(), "bob");
	let store = open(dir.path(), &["postmaster"]);
	assert_eq!(store.account_id("bob"), None);

	let summary = store.assign_account_ids().expect("assign");
	assert_eq!((summary.assigned, summary.replaced), (2, 0));
	let id = store.account_id("bob").expect("bob has one");
	assert_eq!(marker_text(dir.path(), "bob"), format!("{id}\n"));
	assert_eq!(
		registry(dir.path())
			.live(Source::Dynamic, "bob")
			.map(|e| e.id),
		Some(id)
	);
	assert!(store.account_id("postmaster").is_some());
	let file = std::fs::read_to_string(dir.path().join("accounts.toml")).expect("file");
	assert!(file.contains(&format!("id = \"{id}\"")), "{file}");
}

#[test]
fn a_second_start_changes_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::write(dir.path().join("accounts.toml"), OLD_ROW).expect("old file");
	make_directory(dir.path(), "bob");
	let first = open(dir.path(), &["postmaster"]);
	first.assign_account_ids().expect("first start");
	let (bob, postmaster) = (first.account_id("bob"), first.account_id("postmaster"));
	let written = std::fs::read(dir.path().join("accounts.toml")).expect("file");

	let second = open(dir.path(), &["postmaster"]);
	assert_eq!(second.account_id("postmaster"), postmaster, "read at open");
	let summary = second.assign_account_ids().expect("second start");
	assert!(!summary.changed(), "{summary:?}");
	assert_eq!(
		(second.account_id("bob"), second.account_id("postmaster")),
		(bob, postmaster)
	);
	assert_eq!(
		std::fs::read(dir.path().join("accounts.toml")).expect("file"),
		written
	);
}

#[test]
fn a_missing_marker_keeps_the_identifier_when_the_registry_and_the_row_agree() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, old) = with_bob(dir.path());
	std::fs::remove_file(dir.path().join("accounts/bob/account.id")).expect("remove marker");

	let summary = store.assign_account_ids().expect("assign");
	assert_eq!(
		(summary.assigned, summary.replaced, summary.markers),
		(0, 0, 1)
	);
	assert_eq!(store.account_id("bob"), Some(old));
	assert!(!retired(dir.path(), old));
	assert_eq!(marker_text(dir.path(), "bob"), format!("{old}\n"));
}

#[test]
fn a_missing_marker_and_a_row_without_the_field_get_a_new_identifier() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, old) = with_bob(dir.path());
	drop(store);
	// An older release removed the account, with its directory, and made it
	// again: the row has no identifier and there is no marker.
	std::fs::remove_file(dir.path().join("accounts/bob/account.id")).expect("remove marker");
	let file = dir.path().join("accounts.toml");
	let text = std::fs::read_to_string(&file).expect("file");
	let stripped: String = text
		.lines()
		.filter(|line| !line.starts_with("id = "))
		.map(|line| format!("{line}\n"))
		.collect();
	std::fs::write(&file, stripped).expect("rewrite");

	let store = open(dir.path(), &[]);
	let summary = store.assign_account_ids().expect("assign");
	assert_eq!(summary.replaced, 1);
	let new = store.account_id("bob").expect("new identifier");
	assert_ne!(new, old);
	assert!(retired(dir.path(), old));
}

#[test]
fn a_copy_that_holds_another_accounts_identifier_does_not_retire_it() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path(), &[]);
	make_directory(dir.path(), "alice");
	make_directory(dir.path(), "bob");
	store.add(dynamic("alice")).expect("add alice");
	store.add(dynamic("bob")).expect("add bob");
	let alice = store.account_id("alice").expect("alice");
	let bob = store.account_id("bob").expect("bob");
	write_marker(dir.path(), "bob", &format!("{alice}\n"));

	for _ in 0..2 {
		store.assign_account_ids().expect("assign");
		assert_eq!(store.account_id("alice"), Some(alice));
		assert!(!retired(dir.path(), alice));
		assert_eq!(marker_text(dir.path(), "alice"), format!("{alice}\n"));
	}
	let new = store.account_id("bob").expect("bob");
	assert!(new != bob && new != alice);
	assert!(retired(dir.path(), bob));
}

#[test]
fn a_marker_that_disagrees_retires_both_identifiers() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, old) = with_bob(dir.path());
	let other = AccountId::new();
	write_marker(dir.path(), "bob", &format!("{other}\n"));

	let summary = store.assign_account_ids().expect("assign");
	assert_eq!(summary.replaced, 1);
	let new = store.account_id("bob").expect("new identifier");
	assert!(new != old && new != other);
	assert!(retired(dir.path(), old) && retired(dir.path(), other));
}

#[test]
fn a_marker_that_is_not_an_identifier_is_replaced() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, old) = with_bob(dir.path());
	write_marker(dir.path(), "bob", "garbage\n");
	store.assign_account_ids().expect("assign");
	let new = store.account_id("bob").expect("new identifier");
	assert_ne!(new, old);
	assert_eq!(marker_text(dir.path(), "bob"), format!("{new}\n"));
}

#[test]
fn a_retired_identifier_is_not_valid_even_when_the_marker_and_the_row_hold_it() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, old) = with_bob(dir.path());
	let mut registry = registry(dir.path());
	registry.retire(old, "bob", "2026-12-02T10:00:00Z");
	registry.insert(old, "bob", Source::Dynamic, "2026-12-02T10:00:00Z");
	registry
		.save(&crate::directory_store::account_id::registry::path(
			dir.path(),
		))
		.expect("save");

	store.assign_account_ids().expect("assign");
	assert_ne!(store.account_id("bob"), Some(old));
}

#[test]
fn a_row_that_an_older_release_rewrote_without_the_field_gets_it_back() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, id) = with_bob(dir.path());
	drop(store);
	// What the previous release writes: the same row without `id`.
	let file = dir.path().join("accounts.toml");
	let text = std::fs::read_to_string(&file).expect("file");
	let stripped: String = text
		.lines()
		.filter(|line| !line.starts_with("id = "))
		.map(|line| format!("{line}\n"))
		.collect();
	std::fs::write(&file, stripped).expect("rewrite");

	let store = open(dir.path(), &[]);
	assert_eq!(store.account_id("bob"), None);
	let summary = store.assign_account_ids().expect("assign");
	assert_eq!((summary.restored, summary.replaced), (1, 0));
	assert_eq!(
		store.account_id("bob"),
		Some(id),
		"the marker and the registry agree"
	);
}

#[test]
fn a_row_that_disagrees_with_the_marker_and_the_registry_is_replaced() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, id) = with_bob(dir.path());
	drop(store);
	let file = dir.path().join("accounts.toml");
	let other = AccountId::new();
	let text = std::fs::read_to_string(&file).expect("file");
	std::fs::write(&file, text.replace(&id.to_string(), &other.to_string())).expect("edit");

	let store = open(dir.path(), &[]);
	store.assign_account_ids().expect("assign");
	let new = store.account_id("bob").expect("new identifier");
	assert!(new != id && new != other);
	assert!(retired(dir.path(), id) && retired(dir.path(), other));
}

#[test]
fn a_static_account_that_leaves_the_configuration_does_not_pass_its_identifier_on() {
	let dir = tempfile::tempdir().expect("tempdir");
	let first = open(dir.path(), &["postmaster"]);
	first.assign_account_ids().expect("assign");
	let old = first.account_id("postmaster").expect("identifier");

	let without = open(dir.path(), &[]);
	let summary = without.assign_account_ids().expect("assign");
	assert_eq!(summary.retired, 1);
	assert!(retired(dir.path(), old));

	let again = open(dir.path(), &["postmaster"]);
	assert_eq!(
		again.account_id("postmaster"),
		None,
		"retired entries are not read"
	);
	again.assign_account_ids().expect("assign");
	let new = again.account_id("postmaster").expect("identifier");
	assert_ne!(new, old);
}

#[test]
fn a_registry_that_cannot_be_read_stops_the_pass_and_changes_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, id) = with_bob(dir.path());
	std::fs::write(dir.path().join("account-ids.toml"), "[[account").expect("corrupt");
	assert!(store.assign_account_ids().is_err());
	assert_eq!(store.account_id("bob"), Some(id));
	assert_eq!(marker_text(dir.path(), "bob"), format!("{id}\n"));
}

#[test]
fn credentials_of_a_replaced_identifier_keep_working_after_the_fill() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, old) = with_bob(dir.path());
	drop(store);
	std::fs::write(
		dir.path().join("app_passwords.toml"),
		format!(
			"[[accounts.bob.passwords]]\nlabel = \"phone\"\nhash = \"$argon2id$stub\"\naccount_id = \"{old}\"\n"
		),
	)
	.expect("app passwords");
	// An older release removed the account and made it again: the row has no
	// identifier and there is no marker, so the pass replaces the identifier.
	std::fs::remove_file(dir.path().join("accounts/bob/account.id")).expect("remove marker");
	let file = dir.path().join("accounts.toml");
	let text = std::fs::read_to_string(&file).expect("file");
	let stripped: String = text
		.lines()
		.filter(|line| !line.starts_with("id = "))
		.map(|line| format!("{line}\n"))
		.collect();
	std::fs::write(&file, stripped).expect("rewrite");

	let store = open(dir.path(), &[]);
	assert!(store.superseded_account_ids().is_empty());
	store.assign_account_ids().expect("assign");
	let new = store.account_id("bob").expect("new identifier");
	assert_ne!(new, old);
	assert_eq!(
		store.superseded_account_ids().get("bob"),
		Some(&(vec![old], new))
	);
	let held = |id| {
		AppPasswordStore::open(dir.path())
			.expect("open")
			.for_account_held("bob", Some(id))
			.len()
	};
	assert_eq!(held(new), 0, "before the fill the credential names the old");

	assert_eq!(store.fill_app_password_ids().expect("fill"), 1);
	assert_eq!(held(new), 1);
	assert_eq!(store.fill_app_password_ids().expect("again"), 0);
}

#[test]
fn a_pass_that_changes_nothing_reports_no_replaced_identifier() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, _) = with_bob(dir.path());
	store.assign_account_ids().expect("assign");
	assert!(store.superseded_account_ids().is_empty());
}
