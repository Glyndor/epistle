//! The identifier of the owning account, written beside its name.

use std::collections::HashMap;

use super::*;
use crate::directory_store::AccountId;

const ADDRESS: &str = "shop.abcd1234@example.org";

fn file_with(owner: &str) -> tempfile::TempDir {
	let dir = tempfile::tempdir().expect("tempdir");
	let text = format!(
		r#"{{"addresses": {{"{ADDRESS}": {{"address": "{ADDRESS}", "account": "alice",
		"label": "shop", "created_at": 1, "enabled": true{owner}}}}}}}"#
	);
	std::fs::write(dir.path().join("masked.json"), text).expect("write");
	dir
}

#[test]
fn the_owner_id_is_written_beside_the_name_and_read_back() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = AccountId::new();
	let mut store = MaskedAddressStore::open(dir.path()).expect("open");
	let entry = store
		.add_owned("alice", Some(id), "Shop", "example.org", 1)
		.expect("add");
	assert_eq!(entry.owner_id, Some(id));
	let text = std::fs::read_to_string(dir.path().join("masked.json")).expect("file");
	assert!(text.contains(&id.to_string()), "{text}");
	assert!(text.contains("\"account\": \"alice\""), "{text}");
	let reopened = MaskedAddressStore::open(dir.path()).expect("reopen");
	let read = reopened.get(&entry.address).expect("entry");
	assert_eq!(read.owner_id, Some(id));
}

#[test]
fn an_address_made_without_an_identifier_leaves_the_field_out() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut store = MaskedAddressStore::open(dir.path()).expect("open");
	let entry = store.add("alice", "Shop", "example.org", 1).expect("add");
	assert_eq!(entry.owner_id, None);
	let text = std::fs::read_to_string(dir.path().join("masked.json")).expect("file");
	assert!(!text.contains("owner_id"), "{text}");
}

#[test]
fn an_address_without_an_owner_id_reads_as_before() {
	let dir = file_with("");
	let store = MaskedAddressStore::open(dir.path()).expect("open");
	assert_eq!(store.get(ADDRESS).expect("entry").owner_id, None);
	let served = store.entries_held(|_| Some(AccountId::new()));
	assert_eq!(served, vec![(ADDRESS.to_string(), "alice".to_string())]);
}

#[test]
fn a_value_that_is_not_an_identifier_reads_as_none() {
	for owner in [r#", "owner_id": "not-an-id""#, r#", "owner_id": 7"#] {
		let dir = file_with(owner);
		let store = MaskedAddressStore::open(dir.path()).expect("open");
		assert_eq!(store.get(ADDRESS).expect("entry").owner_id, None, "{owner}");
	}
}

#[test]
fn a_name_reused_by_another_account_does_not_inherit_the_address() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (earlier, now) = (AccountId::new(), AccountId::new());
	let mut store = MaskedAddressStore::open(dir.path()).expect("open");
	store
		.add_owned("alice", Some(earlier), "Shop", "example.org", 1)
		.expect("add");
	assert!(store.entries_held(|_| Some(now)).is_empty());
	assert_eq!(store.entries_held(|_| Some(earlier)).len(), 1);
	// An account the store knows no identifier of is read by name, as before.
	assert_eq!(store.entries_held(|_| None).len(), 1);
}

#[test]
fn the_rejected_addresses_are_those_of_an_earlier_holder_enabled_or_not() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (earlier, now) = (AccountId::new(), AccountId::new());
	let mut store = MaskedAddressStore::open(dir.path()).expect("open");
	let off = store
		.add_owned("alice", Some(earlier), "Off", "example.org", 1)
		.expect("add");
	store
		.set_enabled_held("alice", Some(earlier), &off.address, false)
		.expect("disable");
	let on = store
		.add_owned("alice", Some(earlier), "On", "example.org", 2)
		.expect("add");
	let legacy = store.add("alice", "Legacy", "example.org", 3).expect("add");
	let mut rejected = store.rejected(|_| Some(now));
	rejected.sort();
	let mut expected = vec![off.address, on.address];
	expected.sort();
	assert_eq!(rejected, expected);
	assert!(!store.rejected(|_| Some(now)).contains(&legacy.address));
	assert!(store.rejected(|_| Some(earlier)).is_empty());
	assert!(store.rejected(|_| None).is_empty());
}

#[test]
fn a_later_holder_does_not_list_change_or_remove_the_addresses_of_an_earlier_one() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (earlier, now) = (AccountId::new(), AccountId::new());
	let mut store = MaskedAddressStore::open(dir.path()).expect("open");
	let theirs = store
		.add_owned("alice", Some(earlier), "Old", "example.org", 1)
		.expect("add");
	assert!(store.list_for_account_held("alice", Some(now)).is_empty());
	assert_eq!(store.list_for_account_held("alice", Some(earlier)).len(), 1);
	assert!(matches!(
		store.set_enabled_held("alice", Some(now), &theirs.address, false),
		Err(StoreError::NotFound(_))
	));
	assert!(matches!(
		store.remove_held("alice", Some(now), &theirs.address),
		Err(StoreError::NotFound(_))
	));
	assert_eq!(
		store
			.remove_all_for_account_held("alice", Some(now))
			.expect("bulk"),
		0
	);
	let kept = store.get(&theirs.address).expect("still there");
	assert!(kept.enabled);
	assert_eq!(kept.owner_id, Some(earlier));
}

#[test]
fn the_addresses_of_an_earlier_holder_do_not_use_up_the_limit_of_the_next() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (earlier, now) = (AccountId::new(), AccountId::new());
	let mut store = MaskedAddressStore::open(dir.path())
		.expect("open")
		.with_max_per_account(1);
	store
		.add_owned("alice", Some(earlier), "Old", "example.org", 1)
		.expect("add");
	store
		.add_owned("alice", Some(now), "New", "example.org", 2)
		.expect("the earlier holder's address does not count");
	assert!(matches!(
		store.add_owned("alice", Some(now), "More", "example.org", 3),
		Err(StoreError::LimitReached { max: 1 })
	));
}

/// What the previous release reads: the same entry without the new field.
#[derive(serde::Deserialize)]
struct Previous {
	addresses: HashMap<String, PreviousEntry>,
}

#[derive(serde::Deserialize)]
#[allow(dead_code)]
struct PreviousEntry {
	address: String,
	account: String,
	label: String,
	created_at: u64,
	enabled: bool,
	#[serde(default)]
	last_used_at: Option<u64>,
}

#[test]
fn a_previous_release_still_reads_the_file() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut store = MaskedAddressStore::open(dir.path()).expect("open");
	store
		.add_owned("alice", Some(AccountId::new()), "Shop", "example.org", 1)
		.expect("add");
	let text = std::fs::read_to_string(dir.path().join("masked.json")).expect("file");
	let previous: Previous = serde_json::from_str(&text).expect("previous release reads it");
	assert_eq!(previous.addresses.len(), 1);
}
