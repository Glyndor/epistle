//! The identifier type and how an `accounts.toml` row carries it.

use std::collections::HashSet;

use crate::directory_store::{AccountId, DynamicAccount};

#[test]
fn a_new_identifier_is_a_version_7_uuid_that_reads_back() {
	let id = AccountId::new();
	let text = id.to_string();
	assert_eq!(text.len(), 36);
	assert_eq!(id.0.get_version_num(), 7);
	assert_eq!(text.parse::<AccountId>(), Ok(id));
}

#[test]
fn identifiers_do_not_repeat() {
	let ids: HashSet<AccountId> = (0..1000).map(|_| AccountId::new()).collect();
	assert_eq!(ids.len(), 1000);
}

#[test]
fn only_the_hyphenated_version_7_form_parses() {
	let v7 = AccountId::new().to_string();
	assert!(v7.replace('-', "").parse::<AccountId>().is_err());
	assert!(format!("{{{v7}}}").parse::<AccountId>().is_err());
	assert!(
		"550e8400-e29b-41d4-a716-446655440000"
			.parse::<AccountId>()
			.is_err(),
		"a version 4 UUID is not an account identifier"
	);
	assert!("".parse::<AccountId>().is_err());
	assert!("bob".parse::<AccountId>().is_err());
}

#[test]
fn it_is_written_as_a_string() {
	let id = AccountId::new();
	assert_eq!(
		serde_json::to_string(&id).expect("json"),
		format!("\"{id}\"")
	);
	let back: AccountId = serde_json::from_str(&format!("\"{id}\"")).expect("reads back");
	assert_eq!(back, id);
}

const ROW: &str =
	"name = \"bob\"\naddresses = [\"bob@example.org\"]\npassword_hash = \"$argon2id$stub\"\n";

#[test]
fn a_row_without_an_identifier_still_reads() {
	let account: DynamicAccount = toml::from_str(ROW).expect("row from before the field");
	assert_eq!(account.id, None);
}

#[test]
fn a_row_with_an_identifier_reads_it() {
	let id = AccountId::new();
	let account: DynamicAccount =
		toml::from_str(&format!("id = \"{id}\"\n{ROW}")).expect("row with the field");
	assert_eq!(account.id, Some(id));
}

#[test]
fn a_row_with_something_else_in_the_field_reads_as_none() {
	let account: DynamicAccount =
		toml::from_str(&format!("id = \"not an id\"\n{ROW}")).expect("a hand edit");
	assert_eq!(account.id, None);
}

#[test]
fn a_row_without_an_identifier_is_written_without_the_key() {
	let account: DynamicAccount = toml::from_str(ROW).expect("row");
	let text = toml::to_string(&account).expect("serialize");
	assert!(!text.lines().any(|line| line.starts_with("id ")), "{text}");
}

#[test]
fn a_row_with_a_value_of_another_type_still_reads() {
	for value in ["7", "true", "[]", "{ value = \"invalid\" }"] {
		let account: DynamicAccount =
			toml::from_str(&format!("id = {value}\n{ROW}")).expect("a hand edit");
		assert_eq!(account.id, None, "{value}");
	}
}
