//! The identifier of the account, written beside the name its table is keyed by.

use std::collections::HashMap;

use super::*;
use crate::directory_store::AccountId;

fn credential(label: &str, account_id: Option<AccountId>) -> AppPassword {
	AppPassword {
		number: 0,
		rotated_from: 0,
		account_id,
		..super::base::app_password(label, "a-secret")
	}
}

fn file_with(extra: &str) -> tempfile::TempDir {
	let dir = tempfile::tempdir().expect("tempdir");
	let text = format!(
		"[[accounts.alice.passwords]]\nlabel = \"phone\"\nhash = \"$argon2id$stub\"\n{extra}"
	);
	std::fs::write(dir.path().join("app_passwords.toml"), text).expect("write");
	dir
}

#[test]
fn the_account_id_is_written_beside_the_name_and_read_back() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = AccountId::new();
	let mut store = AppPasswordStore::open(dir.path()).expect("open");
	store
		.add("alice", credential("phone", Some(id)))
		.expect("add");
	let text = std::fs::read_to_string(dir.path().join("app_passwords.toml")).expect("file");
	assert!(text.contains(&id.to_string()), "{text}");
	assert!(text.contains("accounts.alice"), "{text}");
	let reopened = AppPasswordStore::open(dir.path()).expect("reopen");
	assert_eq!(reopened.for_account("alice")[0].account_id, Some(id));
}

#[test]
fn a_credential_made_without_an_identifier_leaves_the_field_out() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut store = AppPasswordStore::open(dir.path()).expect("open");
	store.add("alice", credential("phone", None)).expect("add");
	let text = std::fs::read_to_string(dir.path().join("app_passwords.toml")).expect("file");
	assert!(!text.contains("account_id"), "{text}");
}

#[test]
fn a_file_without_the_field_reads_as_before() {
	let dir = file_with("");
	let store = AppPasswordStore::open(dir.path()).expect("open");
	assert_eq!(store.for_account("alice")[0].account_id, None);
}

#[test]
fn a_value_that_is_not_an_identifier_reads_as_none() {
	for extra in ["account_id = \"not-an-id\"\n", "account_id = 7\n"] {
		let dir = file_with(extra);
		let store = AppPasswordStore::open(dir.path()).expect("open");
		assert_eq!(store.for_account("alice")[0].account_id, None, "{extra}");
	}
}

#[test]
fn rotating_and_renaming_keep_the_identifier() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = AccountId::new();
	let mut store = AppPasswordStore::open(dir.path()).expect("open");
	store
		.add("alice", credential("phone", Some(id)))
		.expect("add");
	store
		.rotate("alice", "phone", "$argon2id$new".into())
		.expect("rotate");
	store.rename("alice", "phone", "tablet").expect("rename");
	let reopened = AppPasswordStore::open(dir.path()).expect("reopen");
	assert_eq!(reopened.for_account("alice")[0].account_id, Some(id));
}

/// What the previous release reads: the same table without the new field.
#[derive(serde::Deserialize)]
struct Previous {
	accounts: HashMap<String, PreviousEntry>,
}

#[derive(serde::Deserialize)]
struct PreviousEntry {
	passwords: Vec<PreviousPassword>,
}

#[derive(serde::Deserialize)]
#[allow(dead_code)]
struct PreviousPassword {
	label: String,
	hash: String,
	#[serde(default)]
	expires_at: Option<u64>,
	#[serde(default)]
	ip_cidr: Option<String>,
	#[serde(default)]
	save_sent: Option<bool>,
}

#[test]
fn a_previous_release_still_reads_the_file() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut store = AppPasswordStore::open(dir.path()).expect("open");
	store
		.add("alice", credential("phone", Some(AccountId::new())))
		.expect("add");
	let text = std::fs::read_to_string(dir.path().join("app_passwords.toml")).expect("file");
	let previous: Previous = toml::from_str(&text).expect("previous release reads it");
	assert_eq!(previous.accounts["alice"].passwords.len(), 1);
}

#[test]
fn the_listing_leaves_out_the_credentials_of_an_earlier_holder_of_the_name() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (earlier, now) = (AccountId::new(), AccountId::new());
	let mut store = AppPasswordStore::open(dir.path()).expect("open");
	store
		.add("alice", credential("old", Some(earlier)))
		.expect("add earlier");
	store
		.add("alice", credential("new", Some(now)))
		.expect("add current");
	store
		.add("alice", credential("legacy", None))
		.expect("add legacy");
	let labels = |current: Option<AccountId>| -> Vec<String> {
		store
			.list_held(|_| current)
			.into_iter()
			.map(|(_, label, ..)| label)
			.collect()
	};
	assert_eq!(labels(Some(now)), ["legacy", "new"]);
	assert_eq!(labels(None).len(), 3);
	let held: Vec<&str> = store
		.for_account_held("alice", Some(now))
		.iter()
		.map(|app| app.label.as_str())
		.collect();
	assert_eq!(held, ["new", "legacy"]);
	assert_eq!(store.list().len(), 3);
}
