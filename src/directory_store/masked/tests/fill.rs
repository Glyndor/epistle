//! Giving the masked addresses that predate the identifier the one their
//! account holds now.

use super::*;
use crate::directory_store::AccountId;

fn entry(address: &str, account: &str, owner: Option<AccountId>) -> String {
	let owner = owner.map_or(String::new(), |id| format!(", \"owner_id\": \"{id}\""));
	format!(
		"\"{address}\": {{\"address\": \"{address}\", \"account\": \"{account}\", \"label\": \"shop\", \"created_at\": 1, \"enabled\": true{owner}}}"
	)
}

fn file_with(entries: &[String]) -> tempfile::TempDir {
	let dir = tempfile::tempdir().expect("tempdir");
	let text = format!("{{\"addresses\": {{{}}}}}", entries.join(", "));
	std::fs::write(dir.path().join("masked.json"), text).expect("write");
	dir
}

#[test]
fn an_address_without_an_owner_gets_the_identifier_of_its_account() {
	let (held, other) = (AccountId::new(), AccountId::new());
	let dir = file_with(&[
		entry("one.aaaa1111@example.org", "alice", None),
		entry("two.bbbb2222@example.org", "alice", Some(other)),
		entry("three.cccc3333@example.org", "bob", None),
	]);
	let mut store = MaskedAddressStore::open(dir.path()).expect("open");
	let filled = store
		.fill_owner_ids(|name| (name == "alice").then_some(held))
		.expect("fill");
	assert_eq!(filled, 1);

	let reopened = MaskedAddressStore::open(dir.path()).expect("reopen");
	let owner = |address: &str| reopened.get(address).expect("entry").owner_id;
	assert_eq!(owner("one.aaaa1111@example.org"), Some(held));
	assert_eq!(owner("two.bbbb2222@example.org"), Some(other));
	assert_eq!(owner("three.cccc3333@example.org"), None);
}

#[test]
fn a_pass_with_nothing_to_give_leaves_the_file_alone() {
	let held = AccountId::new();
	let dir = file_with(&[entry("one.aaaa1111@example.org", "alice", Some(held))]);
	let written = std::fs::read(dir.path().join("masked.json")).expect("file");
	let mut store = MaskedAddressStore::open(dir.path()).expect("open");
	assert_eq!(store.fill_owner_ids(|_| Some(held)).expect("fill"), 0);
	assert_eq!(
		std::fs::read(dir.path().join("masked.json")).expect("file"),
		written
	);

	let dir = file_with(&[entry("one.aaaa1111@example.org", "alice", None)]);
	let written = std::fs::read(dir.path().join("masked.json")).expect("file");
	let mut store = MaskedAddressStore::open(dir.path()).expect("open");
	assert_eq!(store.fill_owner_ids(|_| None).expect("fill"), 0);
	assert_eq!(
		std::fs::read(dir.path().join("masked.json")).expect("file"),
		written
	);
}
