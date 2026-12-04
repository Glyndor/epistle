//! `epistle account show` prints the pseudonym of the account's identifier and
//! `epistle account find-log-id` maps it back, for a live account and for a
//! removed one.

use std::path::Path;

use super::*;
use crate::directory_store::{AccountStore, DynamicAccount};
use crate::smtp::auth::tests::base::{fixture_password, hash};

fn store_with(dir: &Path, names: &[&str]) -> AccountStore {
	let store = AccountStore::open(
		dir,
		vec!["example.org".to_string()],
		std::collections::HashMap::new(),
		Vec::new(),
	)
	.expect("open store");
	for name in names {
		add(&store, name);
	}
	store
}

fn add(store: &AccountStore, name: &str) {
	store
		.add(DynamicAccount {
			name: name.to_string(),
			addresses: vec![format!("{name}@example.org")],
			password_hash: hash(fixture_password()),
			..DynamicAccount::default()
		})
		.expect("add account");
}

fn find(store: &AccountStore, id: &str, json: bool) -> (ExitCode, String) {
	let mut out = Vec::new();
	let code = account::find_log_id_with_store(store, id, &mut out, json);
	(code, String::from_utf8(out).expect("utf8"))
}

#[test]
fn show_prints_the_pseudonym_of_the_identifier() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with(dir.path(), &["bob"]);
	let id = store.account_id("bob").expect("bob has an identifier");
	let mut out = Vec::new();
	assert_eq!(
		account::show_with_store(&store, "bob", &mut out),
		ExitCode::SUCCESS
	);
	let text = String::from_utf8(out).expect("utf8");
	assert!(
		text.contains(&format!("log_id: {}\n", crate::log_id::of(&id))),
		"`account show` must print the pseudonym of the identifier"
	);
	assert!(
		!text.contains(&crate::log_id::legacy("bob")),
		"`account show` must not print the name-derived pseudonym"
	);
}

#[test]
fn find_log_id_maps_an_identifier_pseudonym_back_to_a_live_account() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with(dir.path(), &["bob", "carol"]);
	let id = store.account_id("carol").expect("identifier");
	let (code, text) = find(&store, &crate::log_id::of(&id), false);
	assert_eq!(code, ExitCode::SUCCESS);
	assert_eq!(text, "carol\n");
}

#[test]
fn find_log_id_resolves_both_formats_of_one_account() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with(dir.path(), &["bob"]);
	let id = store.account_id("bob").expect("identifier");
	let (new_code, new_text) = find(&store, &crate::log_id::of(&id), false);
	let (old_code, old_text) = find(&store, &crate::log_id::legacy("bob"), false);
	assert_eq!((new_code, new_text.as_str()), (ExitCode::SUCCESS, "bob\n"));
	assert_eq!((old_code, old_text.as_str()), (ExitCode::SUCCESS, "bob\n"));
}

#[test]
fn a_recreated_account_has_another_pseudonym_and_the_old_one_says_removed() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with(dir.path(), &["bob"]);
	let first = store.account_id("bob").expect("identifier");
	store.remove("bob").expect("remove");
	add(&store, "bob");
	let second = store.account_id("bob").expect("new identifier");
	assert_ne!(crate::log_id::of(&first), crate::log_id::of(&second));

	let (code, text) = find(&store, &crate::log_id::of(&first), false);
	assert_eq!(
		(code, text.as_str()),
		(ExitCode::SUCCESS, "bob (removed)\n")
	);
	let (code, text) = find(&store, &crate::log_id::of(&second), false);
	assert_eq!((code, text.as_str()), (ExitCode::SUCCESS, "bob\n"));
}

#[test]
fn find_log_id_json_lists_live_accounts_and_the_removed_ones_apart() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with(dir.path(), &["bob"]);
	let first = crate::log_id::of(&store.account_id("bob").expect("identifier"));
	store.remove("bob").expect("remove");
	let (code, text) = find(&store, &first, true);
	assert_eq!(code, ExitCode::SUCCESS);
	let view: serde_json::Value = serde_json::from_str(&text).expect("json");
	assert_eq!(
		view,
		serde_json::json!({"log_id": first, "accounts": [], "removed": ["bob"]})
	);
}

#[test]
fn find_log_id_reports_no_match_for_an_unknown_identifier_pseudonym() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with(dir.path(), &["bob"]);
	let unknown = format!("acct-{}", "0".repeat(32));
	let (code, text) = find(&store, &unknown, false);
	assert_eq!(code, ExitCode::from(2));
	assert!(text.is_empty(), "a miss must print nothing on stdout");
}
