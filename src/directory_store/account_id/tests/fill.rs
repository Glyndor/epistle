//! The records that predate the identifier, filled through the store: the
//! files and the mirrors the running server reads.

use super::fixtures::{dynamic, open};
use crate::directory_store::SqlAccount;

const ADDRESS: &str = "shop.abcd1234@example.org";

fn write_old_records(dir: &std::path::Path) {
	std::fs::write(
		dir.join("app_passwords.toml"),
		"[[accounts.bob.passwords]]\nlabel = \"phone\"\nhash = \"$argon2id$stub\"\n",
	)
	.expect("app passwords");
	std::fs::write(
		dir.join("masked.json"),
		format!(
			"{{\"addresses\": {{\"{ADDRESS}\": {{\"address\": \"{ADDRESS}\", \"account\": \"bob\", \"label\": \"shop\", \"created_at\": 1, \"enabled\": true}}}}}}"
		),
	)
	.expect("masked");
}

#[test]
fn the_store_gives_the_old_records_the_identifier_its_account_holds() {
	let dir = tempfile::tempdir().expect("tempdir");
	write_old_records(dir.path());
	let store = open(dir.path(), &["bob"]);
	store.assign_account_ids().expect("assign");
	let id = store.account_id("bob").expect("identifier");

	assert_eq!(store.fill_app_password_ids().expect("app passwords"), 1);
	assert_eq!(store.for_account("bob")[0].account_id, Some(id));
	assert_eq!(store.fill_masked_owner_ids().expect("masked"), 1);
	let masked = store.masked_handle();
	let owner = masked
		.read()
		.expect("lock")
		.get(ADDRESS)
		.map(|e| e.owner_id);
	assert_eq!(owner, Some(Some(id)));

	assert_eq!(store.fill_app_password_ids().expect("again"), 0);
	assert_eq!(store.fill_masked_owner_ids().expect("again"), 0);
}

#[test]
fn an_account_that_has_no_identifier_leaves_its_records_as_they_are() {
	let dir = tempfile::tempdir().expect("tempdir");
	write_old_records(dir.path());
	let store = open(dir.path(), &["bob"]);
	assert_eq!(store.fill_app_password_ids().expect("app passwords"), 0);
	assert_eq!(store.fill_masked_owner_ids().expect("masked"), 0);
	assert_eq!(store.for_account("bob")[0].account_id, None);
}

#[test]
fn every_account_that_holds_an_identifier_is_listed_once() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path(), &["fixed"]);
	store.add(dynamic("made")).expect("add");
	store.assign_account_ids().expect("assign");
	store.set_sql_accounts(vec![SqlAccount {
		name: "listed".to_string(),
		addresses: vec!["listed@example.org".to_string()],
		password_hash: None,
	}]);
	let mut names: Vec<String> = store
		.accounts_with_ids()
		.into_iter()
		.map(|(name, _)| name)
		.collect();
	names.sort();
	assert_eq!(names, ["fixed", "listed", "made"]);
}
