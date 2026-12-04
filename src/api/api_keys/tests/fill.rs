//! Giving the keys that predate the identifier the one their account holds now.

use super::*;
use crate::directory_store::{AccountId, Superseded};

fn row(label: &str, account: Option<&str>, id: Option<AccountId>) -> String {
	let account = account.map_or(String::new(), |name| format!("account = \"{name}\"\n"));
	let id = id.map_or(String::new(), |id| format!("account_id = \"{id}\"\n"));
	format!(
		"[[keys]]\nlabel = \"{label}\"\nhash = \"{}\"\nscopes = [\"send\"]\n{account}{id}\n",
		sha256_hash(label)
	)
}

fn file_with(rows: &[String]) -> tempfile::TempDir {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::write(dir.path().join("api_keys.toml"), rows.concat()).expect("write");
	dir
}

#[test]
fn a_bound_key_without_an_identifier_gets_the_one_its_account_holds() {
	let (held, other) = (AccountId::new(), AccountId::new());
	let dir = file_with(&[
		row("first", Some("alice"), None),
		row("second", Some("bob"), None),
		row("third", Some("alice"), Some(other)),
		row("fourth", None, None),
	]);
	let mut store = ApiKeyStore::open(dir.path()).expect("open");
	let filled = store
		.fill_account_ids(|name| (name == "alice").then_some(held), &Superseded::new())
		.expect("fill");
	assert_eq!(filled, 1);

	let reopened = ApiKeyStore::open(dir.path()).expect("reopen");
	let id_of = |label: &str| {
		reopened
			.keys()
			.iter()
			.find(|key| key.label == label)
			.expect("key")
			.account_id
	};
	assert_eq!(id_of("first"), Some(held));
	assert_eq!(id_of("second"), None, "its account has none");
	assert_eq!(id_of("third"), Some(other), "never rewritten");
	assert_eq!(id_of("fourth"), None, "bound to no account");
}

#[test]
fn a_pass_with_nothing_to_give_leaves_the_file_alone() {
	let held = AccountId::new();
	let dir = file_with(&[row("first", Some("alice"), None)]);
	let written = std::fs::read(dir.path().join("api_keys.toml")).expect("file");
	let mut store = ApiKeyStore::open(dir.path()).expect("open");
	assert_eq!(
		store
			.fill_account_ids(|_| None, &Superseded::new())
			.expect("fill"),
		0
	);
	assert_eq!(
		std::fs::read(dir.path().join("api_keys.toml")).expect("file"),
		written
	);
	assert_eq!(
		store
			.fill_account_ids(|_| Some(held), &Superseded::new())
			.expect("fill"),
		1
	);
	assert_eq!(
		store
			.fill_account_ids(|_| Some(held), &Superseded::new())
			.expect("again"),
		0
	);
}

#[test]
fn a_key_that_carries_a_replaced_identifier_gets_the_new_one() {
	let (old, new, other) = (AccountId::new(), AccountId::new(), AccountId::new());
	let dir = file_with(&[
		row("first", Some("alice"), Some(old)),
		row("second", Some("alice"), Some(other)),
		row("third", Some("bob"), Some(old)),
	]);
	let superseded = Superseded::from([("alice".to_string(), (vec![old], new))]);
	let mut store = ApiKeyStore::open(dir.path()).expect("open");
	let filled = store.fill_account_ids(|_| None, &superseded).expect("fill");
	assert_eq!(filled, 1);

	let reopened = ApiKeyStore::open(dir.path()).expect("reopen");
	let id_of = |label: &str| {
		reopened
			.keys()
			.iter()
			.find(|key| key.label == label)
			.expect("key")
			.account_id
	};
	assert_eq!(id_of("first"), Some(new));
	assert_eq!(id_of("second"), Some(other));
	assert_eq!(id_of("third"), Some(old));
}
