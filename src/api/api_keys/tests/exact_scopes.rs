//! A key is stored with exactly the scopes it was asked for, both when it is
//! added directly and when another key makes it, and reads back the same after
//! the store is opened again.

use super::*;
use crate::api::api_keys::grants::{ALL, stored_form};
use crate::api::api_keys::issue::{Ask, Caller, Reach, World};

/// A server where every domain is hosted and the account `ann` exists.
struct Server;

impl World for Server {
	fn account_known(&self, name: &str) -> bool {
		name == "ann"
	}
	fn account_addresses(&self, _name: &str) -> Vec<String> {
		vec!["ann@a.example".to_string()]
	}
	fn hosts(&self, _domain: &str) -> bool {
		true
	}
}

/// The scopes a key holds, in the order of [`ALL`], for comparing exactly.
fn sorted(held: Option<Vec<Scope>>) -> Vec<Scope> {
	let mut held = held.expect("a key that holds no scope holds every one");
	held.sort_by_key(|scope| ALL.iter().position(|other| other == scope));
	held
}

fn names_of(names: &[&str]) -> Vec<String> {
	names.iter().map(|name| (*name).to_string()).collect()
}

/// A key as a caller hands it to `add`: `two_fields` gives the pair
/// `stored_form` returns, otherwise only the names as asked, in `scopes`.
fn key_asking(label: &str, names: &[&str], account: Option<&str>, two_fields: bool) -> ApiKey {
	let names = names_of(names);
	let (scopes, grants) = if two_fields {
		stored_form(&names, account.is_some()).expect("stored form")
	} else {
		(names, Vec::new())
	};
	ApiKey {
		label: label.to_string(),
		hash: sha256_hash(&format!("secret-{label}")),
		expires_at: None,
		ip_cidr: None,
		scopes,
		grants,
		domains: Vec::new(),
		account: account.map(str::to_string),
		auto_submitted: false,
		account_id: None,
	}
}

/// Add the key, check the scopes it holds, open the store again and check
/// them once more.
fn assert_stored_exactly(key: ApiKey, expected: &[Scope]) {
	let label = key.label.clone();
	let dir = tempfile::tempdir().expect("tempdir");
	let mut store = ApiKeyStore::open(dir.path()).expect("open");
	store.add(key).expect("add");
	let held = store
		.keys()
		.iter()
		.find(|stored| stored.label == label)
		.expect("stored");
	assert_eq!(
		sorted(held.reach()),
		sorted(Some(expected.to_vec())),
		"after add"
	);
	let reopened = ApiKeyStore::open(dir.path()).expect("reopen");
	let held = reopened
		.keys()
		.iter()
		.find(|stored| stored.label == label)
		.expect("stored after reopen");
	assert_eq!(
		sorted(held.reach()),
		sorted(Some(expected.to_vec())),
		"after reopen"
	);
}

/// Both forms of one request, for the same expected scopes.
fn assert_both_forms(names: &[&str], account: Option<&str>, expected: &[Scope]) {
	assert_stored_exactly(key_asking("names", names, account, false), expected);
	assert_stored_exactly(key_asking("pair", names, account, true), expected);
}

#[test]
fn manage_read_alone_stays_manage_read() {
	assert_both_forms(&["manage:read"], None, &[Scope::ManageRead]);
}

#[test]
fn mail_read_alone_stays_mail_read() {
	assert_both_forms(&["mail:read"], None, &[Scope::MailRead]);
}

#[test]
fn manage_write_alone_stays_manage_write() {
	assert_both_forms(&["manage:write"], None, &[Scope::ManageWrite]);
}

#[test]
fn mail_write_alone_stays_mail_write() {
	assert_both_forms(&["mail:write"], None, &[Scope::MailWrite]);
}

#[test]
fn ban_alone_stays_ban() {
	assert_both_forms(&["ban"], None, &[Scope::Ban]);
}

#[test]
fn health_alone_stays_health() {
	assert_both_forms(&["health"], None, &[Scope::Health]);
}

#[test]
fn key_alone_stays_key() {
	assert_both_forms(&["key"], None, &[Scope::Key]);
}

#[test]
fn manage_read_and_send_stay_exactly_those() {
	assert_both_forms(
		&["manage:read", "send"],
		None,
		&[Scope::ManageRead, Scope::Send],
	);
}

#[test]
fn legacy_read_alone_keeps_both_halves() {
	assert_stored_exactly(
		key_asking("legacy", &["read"], None, false),
		&[Scope::ManageRead, Scope::MailRead],
	);
	assert_stored_exactly(
		key_asking("legacy-pair", &["read"], None, true),
		&[Scope::ManageRead, Scope::MailRead],
	);
}

#[test]
fn account_bound_mail_read_stays_mail_read() {
	assert_both_forms(&["mail:read"], Some("ann"), &[Scope::MailRead]);
}

#[test]
fn every_scope_stays_exactly_itself_in_both_forms() {
	for scope in ALL {
		let name = scope.as_str();
		assert_both_forms(&[name], None, &[scope]);
	}
}

#[test]
fn stored_pair_with_a_placeholder_read_does_not_widen() {
	// `ban` has no 0.14.0 name, so the pair holds the placeholder `read`
	// in `scopes`; the stored key must still hold only `ban`.
	let key = key_asking("placeholder", &["ban"], None, true);
	assert_eq!(key.scopes, ["read"]);
	assert_eq!(key.grants, ["ban"]);
	assert_stored_exactly(key, &[Scope::Ban]);
}

#[test]
fn key_made_by_a_key_holding_key_and_manage_read_is_exactly_manage_read() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut store = ApiKeyStore::open(dir.path()).expect("open");
	let maker_hash = sha256_hash("maker-secret");
	let maker = ApiKey {
		label: "maker".to_string(),
		hash: maker_hash.clone(),
		expires_at: None,
		ip_cidr: None,
		scopes: names_of(&["read"]),
		grants: names_of(&["key", "manage:read"]),
		domains: Vec::new(),
		account: None,
		auto_submitted: false,
		account_id: None,
	};
	store.add(maker.clone()).expect("add maker");
	let caller = Caller::new(
		Reach::of_key(&maker, None),
		"maker".to_string(),
		maker_hash,
		None,
	);
	let child = key_asking("child", &["manage:read"], None, true);
	let wanted = Reach::of_key(&child, None);
	let ask = Ask {
		caller: &caller,
		wanted: &wanted,
		max_keys: 100,
		world: &Server,
	};
	store
		.add_by(child, None, ask)
		.expect("the maker may make it");
	assert_eq!(
		sorted(held_reach(&store, "child")),
		[Scope::ManageRead],
		"after add"
	);
	let reopened = ApiKeyStore::open(dir.path()).expect("reopen");
	assert_eq!(
		sorted(held_reach(&reopened, "child")),
		[Scope::ManageRead],
		"after reopen"
	);
}

/// What the stored key with `label` holds.
fn held_reach(store: &ApiKeyStore, label: &str) -> Option<Vec<Scope>> {
	store
		.keys()
		.iter()
		.find(|stored| stored.label == label)
		.expect("stored")
		.reach()
}

#[test]
fn key_made_by_a_key_is_refused_when_its_stored_reach_is_wider_than_asked() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut store = ApiKeyStore::open(dir.path()).expect("open");
	let maker_hash = sha256_hash("maker-secret");
	let maker = ApiKey {
		label: "maker".to_string(),
		hash: maker_hash.clone(),
		expires_at: None,
		ip_cidr: None,
		scopes: names_of(&["read"]),
		grants: names_of(&["key", "manage:read"]),
		domains: Vec::new(),
		account: None,
		auto_submitted: false,
		account_id: None,
	};
	store.add(maker.clone()).expect("add maker");
	let caller = Caller::new(
		Reach::of_key(&maker, None),
		"maker".to_string(),
		maker_hash,
		None,
	);
	// The request asks for `manage:read` alone, but the key written holds
	// both halves of `read`, which the maker does not reach.
	let asked = Reach {
		scopes: Some(vec![Scope::ManageRead]),
		..Reach::default()
	};
	let child = key_asking("child", &["read"], None, true);
	let ask = Ask {
		caller: &caller,
		wanted: &asked,
		max_keys: 100,
		world: &Server,
	};
	let refused = store
		.add_by(child, None, ask)
		.expect_err("wider than asked");
	assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);
	assert!(store.keys().iter().all(|stored| stored.label != "child"));
}
