//! The identifier as a client is shown it, and the name or identifier a
//! client sends back.

use super::fixtures::{dynamic, open, with_bob};
use crate::directory_store::{AccountId, wire_id};

#[test]
fn an_account_without_an_identifier_is_shown_by_its_name() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path(), &["alice"]);
	assert_eq!(store.account_id("alice"), None);
	assert_eq!(store.account_wire_id("alice"), "alice");
	assert_eq!(store.account_wire_id("nobody"), "nobody");
	assert_eq!(wire_id("alice", None), "alice");
}

#[test]
fn an_account_with_an_identifier_is_shown_by_it() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, id) = with_bob(dir.path());
	assert_eq!(store.account_wire_id("bob"), id.to_string());
	assert_eq!(wire_id("bob", Some(id)), id.to_string());
}

#[test]
fn a_static_account_is_shown_by_its_identifier_once_it_has_one() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path(), &["alice"]);
	store.assign_account_ids().expect("assign");
	let id = store.account_id("alice").expect("alice has one");
	assert_eq!(store.account_wire_id("alice"), id.to_string());
	assert_eq!(
		store.resolve_wire_id(&id.to_string()),
		Some("alice".to_string())
	);
}

#[test]
fn the_identifier_and_the_name_both_resolve_to_the_name() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, id) = with_bob(dir.path());
	assert_eq!(
		store.resolve_wire_id(&id.to_string()),
		Some("bob".to_string())
	);
	assert_eq!(store.resolve_wire_id("bob"), Some("bob".to_string()));
}

#[test]
fn a_text_that_is_not_an_identifier_is_returned_as_a_name_whether_or_not_it_exists() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, _) = with_bob(dir.path());
	assert_eq!(store.resolve_wire_id("nobody"), Some("nobody".to_string()));
}

#[test]
fn an_identifier_no_account_holds_resolves_to_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, _) = with_bob(dir.path());
	assert_eq!(store.resolve_wire_id(&AccountId::new().to_string()), None);
}

#[test]
fn a_retired_identifier_resolves_to_nothing_and_its_name_gets_a_new_one() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, first) = with_bob(dir.path());
	store.remove("bob").expect("remove");
	assert_eq!(store.resolve_wire_id(&first.to_string()), None);

	store.add(dynamic("bob")).expect("add again");
	let second = store.account_id("bob").expect("second identifier");
	assert_eq!(store.resolve_wire_id(&first.to_string()), None);
	assert_eq!(
		store.resolve_wire_id(&second.to_string()),
		Some("bob".to_string())
	);
}
