//! Giving the credentials that predate the identifier the one their account
//! holds now.

use super::*;
use crate::directory_store::{AccountId, Superseded};

fn credential(label: &str, account_id: Option<AccountId>) -> AppPassword {
	AppPassword {
		account_id,
		..super::base::app_password(label, "a-secret")
	}
}

#[test]
fn a_credential_without_an_identifier_gets_the_one_its_account_holds() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (held, other) = (AccountId::new(), AccountId::new());
	let mut store = AppPasswordStore::open(dir.path()).expect("open");
	store.add("alice", credential("phone", None)).expect("add");
	store
		.add("alice", credential("tablet", Some(other)))
		.expect("add");
	store.add("bob", credential("laptop", None)).expect("add");

	let mut seen = 0;
	let filled = store
		.fill_account_ids(
			|name| (name == "alice").then_some(held),
			&Superseded::new(),
			|entries| seen = entries.len(),
		)
		.expect("fill");
	assert_eq!((filled, seen), (1, 3));

	let reopened = AppPasswordStore::open(dir.path()).expect("reopen");
	let alice = reopened.for_account("alice");
	let by_label = |label: &str| alice.iter().find(|app| app.label == label).expect("label");
	assert_eq!(by_label("phone").account_id, Some(held));
	assert_eq!(
		by_label("tablet").account_id,
		Some(other),
		"never rewritten"
	);
	assert_eq!(reopened.for_account("bob")[0].account_id, None);
}

#[test]
fn a_second_pass_and_a_pass_with_nothing_to_give_leave_the_file_alone() {
	let dir = tempfile::tempdir().expect("tempdir");
	let held = AccountId::new();
	let mut store = AppPasswordStore::open(dir.path()).expect("open");
	store.add("alice", credential("phone", None)).expect("add");
	let nobody = |_: &str| None;
	let written = std::fs::read(dir.path().join("app_passwords.toml")).expect("file");
	assert_eq!(
		store
			.fill_account_ids(nobody, &Superseded::new(), |_| {})
			.expect("fill"),
		0
	);
	assert_eq!(
		std::fs::read(dir.path().join("app_passwords.toml")).expect("file"),
		written
	);

	let id_of = |_: &str| Some(held);
	assert_eq!(
		store
			.fill_account_ids(id_of, &Superseded::new(), |_| {})
			.expect("fill"),
		1
	);
	let filled = std::fs::read(dir.path().join("app_passwords.toml")).expect("file");
	assert_eq!(
		store
			.fill_account_ids(id_of, &Superseded::new(), |_| {})
			.expect("again"),
		0
	);
	assert_eq!(
		std::fs::read(dir.path().join("app_passwords.toml")).expect("file"),
		filled
	);
}

#[test]
fn a_credential_that_carries_a_replaced_identifier_gets_the_new_one() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (old, new, other) = (AccountId::new(), AccountId::new(), AccountId::new());
	let mut store = AppPasswordStore::open(dir.path()).expect("open");
	store
		.add("alice", credential("phone", Some(old)))
		.expect("add");
	store
		.add("alice", credential("tablet", Some(other)))
		.expect("add");
	store
		.add("bob", credential("laptop", Some(old)))
		.expect("add");
	let superseded = Superseded::from([("alice".to_string(), (vec![old], new))]);

	let filled = store
		.fill_account_ids(|_| None, &superseded, |_| {})
		.expect("fill");
	assert_eq!(filled, 1);

	let reopened = AppPasswordStore::open(dir.path()).expect("reopen");
	let alice = reopened.for_account("alice");
	let by_label = |label: &str| alice.iter().find(|app| app.label == label).expect("label");
	assert_eq!(by_label("phone").account_id, Some(new));
	assert_eq!(by_label("tablet").account_id, Some(other));
	assert_eq!(reopened.for_account("bob")[0].account_id, Some(old));
}
