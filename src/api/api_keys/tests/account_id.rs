//! The identifier of the account a key is bound to, written beside its name.

use super::*;
use crate::directory_store::{AccountId, AccountStore, DynamicAccount};

fn bound(label: &str, account: Option<&str>) -> ApiKey {
	ApiKey {
		grants: Vec::new(),
		label: label.to_string(),
		hash: sha256_hash(label),
		expires_at: None,
		ip_cidr: None,
		scopes: vec![Scope::Send.as_str().to_string()],
		domains: Vec::new(),
		account: account.map(str::to_string),
		auto_submitted: false,
		account_id: None,
	}
}

fn accounts_with_alice(dir: &Path) -> AccountStore {
	let accounts = AccountStore::open(
		dir,
		vec!["example.org".to_string()],
		std::collections::HashMap::new(),
		Vec::new(),
	)
	.expect("open accounts");
	accounts
		.add(DynamicAccount {
			name: "alice".to_string(),
			addresses: vec!["alice@example.org".to_string()],
			password_hash: "$argon2id$stub".to_string(),
			..Default::default()
		})
		.expect("add alice");
	accounts
}

fn file_with(extra: &str) -> tempfile::TempDir {
	let dir = tempfile::tempdir().expect("tempdir");
	let text = format!(
		"[[keys]]\nlabel = \"old\"\nhash = \"{}\"\nscopes = [\"send\"]\naccount = \"alice\"\n{extra}",
		sha256_hash("old")
	);
	std::fs::write(dir.path().join("api_keys.toml"), text).expect("write");
	dir
}

#[test]
fn a_bound_key_is_written_with_the_identifier_of_its_account() {
	let dir = tempfile::tempdir().expect("tempdir");
	let accounts = accounts_with_alice(dir.path());
	let id = accounts
		.account_id("alice")
		.expect("alice has an identifier");
	let mut store = ApiKeyStore::open(dir.path()).expect("open");
	store
		.add_bound(bound("bot", Some("alice")), None, None, &accounts)
		.expect("add");
	assert_eq!(store.keys()[0].account_id, Some(id));
	let text = std::fs::read_to_string(dir.path().join("api_keys.toml")).expect("file");
	assert!(text.contains(&id.to_string()), "{text}");
	assert!(text.contains("account = \"alice\""), "{text}");
	let reopened = ApiKeyStore::open(dir.path()).expect("reopen");
	assert_eq!(reopened.keys()[0].account_id, Some(id));
}

#[test]
fn a_key_bound_to_no_account_leaves_the_field_out() {
	let dir = tempfile::tempdir().expect("tempdir");
	let accounts = accounts_with_alice(dir.path());
	let mut store = ApiKeyStore::open(dir.path()).expect("open");
	store
		.add_bound(bound("admin", None), None, None, &accounts)
		.expect("add");
	let text = std::fs::read_to_string(dir.path().join("api_keys.toml")).expect("file");
	assert!(!text.contains("account_id"), "{text}");
}

#[test]
fn a_file_without_the_field_reads_as_before() {
	let dir = file_with("");
	let store = ApiKeyStore::open(dir.path()).expect("open");
	assert_eq!(store.keys()[0].account_id, None);
	assert_eq!(store.keys()[0].account.as_deref(), Some("alice"));
}

#[test]
fn a_value_that_is_not_an_identifier_reads_as_none() {
	for extra in ["account_id = \"not-an-id\"\n", "account_id = 7\n"] {
		let dir = file_with(extra);
		let store = ApiKeyStore::open(dir.path()).expect("open");
		assert_eq!(store.keys()[0].account_id, None, "{extra}");
	}
}

#[test]
fn the_principal_of_a_key_carries_the_identifier() {
	let id = AccountId::new();
	let mut key = bound("bot", Some("alice"));
	key.account_id = Some(id);
	let principal = crate::api::Principal::of_key(&key, None);
	assert_eq!(principal.bound_account_id(), Some(id));
	let unbound = crate::api::Principal::of_key(&bound("admin", None), None);
	assert_eq!(unbound.bound_account_id(), None);
}

/// What the previous release reads: the same key without the new field.
#[derive(serde::Deserialize)]
struct Previous {
	keys: Vec<PreviousKey>,
}

#[derive(serde::Deserialize)]
#[allow(dead_code)]
struct PreviousKey {
	label: String,
	hash: String,
	#[serde(default)]
	scopes: Vec<String>,
	#[serde(default)]
	account: Option<String>,
}

#[test]
fn a_previous_release_still_reads_the_file() {
	let dir = tempfile::tempdir().expect("tempdir");
	let accounts = accounts_with_alice(dir.path());
	let mut store = ApiKeyStore::open(dir.path()).expect("open");
	store
		.add_bound(bound("bot", Some("alice")), None, None, &accounts)
		.expect("add");
	let text = std::fs::read_to_string(dir.path().join("api_keys.toml")).expect("file");
	let previous: Previous = toml::from_str(&text).expect("previous release reads it");
	assert_eq!(previous.keys.len(), 1);
}
