//! The rules of an account and of an alias, from the store to the directory.

use super::base::*;
use super::*;
use crate::address_rules::{AddressRules, RuleList};
use crate::smtp::address::Address;

fn add(rules: &mut AddressRules, list: RuleList, entries: &[&str]) -> Result<(), StoreError> {
	let entries: Vec<String> = entries.iter().map(|entry| entry.to_string()).collect();
	rules
		.add(list, &entries)
		.map(drop)
		.map_err(|error| StoreError::Invalid(error.to_string()))
}

#[test]
fn rules_are_stored_persisted_and_reach_the_directory() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open_store(dir.path());
	store.add(dynamic("bob", "bob@example.org")).expect("add");
	let handle = store.handle();

	let (before, after) = store
		.edit_rules("bob", |rules| {
			add(rules, RuleList::AllowFrom, &["partner.example"])
		})
		.expect("edit");
	assert!(before.is_empty());
	assert_eq!(after.allow_from, ["partner.example"]);

	let directory = handle.current();
	let bob = Address::parse("bob@example.org").expect("address");
	let resolution = directory.resolve(&bob);
	let held = directory.inbound_rules(&bob, &resolution);
	assert_eq!(held.len(), 1);
	assert!(held[0].refuses_sender("anyone@elsewhere.example"));
	assert!(!held[0].refuses_sender("anyone@partner.example"));
	assert!(directory.account_rules("bob").is_some());
	assert!(directory.account_rules("alice").is_none());

	let reopened = open_store(dir.path());
	assert_eq!(
		reopened.rules("bob").expect("dynamic").allow_from,
		["partner.example"]
	);
}

#[test]
fn an_account_that_never_had_rules_keeps_a_file_without_them() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open_store(dir.path());
	store.add(dynamic("bob", "bob@example.org")).expect("add");
	let before = std::fs::read_to_string(store.store_path()).expect("accounts.toml");
	assert!(!before.contains("rules"), "{before}");
	store
		.edit_rules("bob", |rules| {
			add(rules, RuleList::DenyTo, &["example.net"])
		})
		.expect("edit");
	let during = std::fs::read_to_string(store.store_path()).expect("accounts.toml");
	assert!(during.contains("deny_to"), "{during}");
	store
		.edit_rules("bob", |rules| {
			rules.clear_all();
			Ok(())
		})
		.expect("edit");
	assert_eq!(
		before,
		std::fs::read_to_string(store.store_path()).expect("accounts.toml")
	);
}

#[test]
fn a_file_written_without_the_field_reads_as_no_rules() {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::write(
		dir.path().join("accounts.toml"),
		"[[accounts]]\nname = \"bob\"\naddresses = [\"bob@example.org\"]\npassword_hash = \"$argon2id$stub\"\n",
	)
	.expect("accounts.toml");
	let store = open_store(dir.path());
	assert!(store.rules("bob").expect("dynamic").is_empty());
}

#[test]
fn a_static_or_unknown_account_has_no_rules_to_edit() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open_store(dir.path());
	assert!(store.rules("alice").is_none());
	assert!(store.rules("nobody").is_none());
	let result = store.edit_rules("alice", |rules| {
		add(rules, RuleList::DenyTo, &["example.net"])
	});
	assert!(matches!(result, Err(StoreError::NotFound(_))));
}

#[test]
fn a_refused_edit_leaves_the_rules_as_they_were() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open_store(dir.path());
	store.add(dynamic("bob", "bob@example.org")).expect("add");
	let result = store.edit_rules("bob", |rules| {
		add(rules, RuleList::DenyTo, &["not an address"])
	});
	assert!(matches!(result, Err(StoreError::Invalid(_))));
	assert!(store.rules("bob").expect("dynamic").is_empty());
}

#[test]
fn the_rules_of_an_alias_reach_the_directory_with_those_of_its_members() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut team = super::alias_switches::alias_for_team();
	team.members = vec![
		"alice@example.org".to_string(),
		"bob@example.org".to_string(),
	];
	add(&mut team.rules, RuleList::AllowFrom, &["partner.example"]).expect("valid");
	let store = open_store(dir.path()).with_aliases(vec![team]);
	store.add(dynamic("bob", "bob@example.org")).expect("add");
	store
		.edit_rules("bob", |rules| {
			add(rules, RuleList::DenyFrom, &["bad@partner.example"])
		})
		.expect("edit");
	let directory = store.handle().current();
	let team = Address::parse("team@example.org").expect("address");
	let resolution = directory.resolve(&team);
	let held = directory.inbound_rules(&team, &resolution);
	assert_eq!(held.len(), 2, "the alias's own rules and bob's");
	assert!(
		held.iter()
			.any(|rules| rules.refuses_sender("x@elsewhere.example"))
	);
	assert!(
		held.iter()
			.any(|rules| rules.refuses_sender("bad@partner.example"))
	);
	assert!(
		!held
			.iter()
			.all(|rules| rules.refuses_sender("good@partner.example"))
	);
}

#[test]
fn an_entry_that_does_not_parse_leaves_the_list_restrictive_and_the_store_open() {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::write(
		dir.path().join("accounts.toml"),
		"[[accounts]]\nname = \"bob\"\naddresses = [\"bob@example.org\"]\n\
		 password_hash = \"$argon2id$stub\"\n[accounts.rules]\nallow_from = [\"not an address\"]\n",
	)
	.expect("accounts.toml");
	let store = open_store(dir.path());
	let held = store.rules("bob").expect("dynamic");
	assert!(held.validate().is_err());
	let directory = store.handle().current();
	let bob = Address::parse("bob@example.org").expect("address");
	let resolution = directory.resolve(&bob);
	let judges = directory.inbound_rules(&bob, &resolution);
	assert_eq!(judges.len(), 1);
	assert!(judges[0].refuses_sender("anyone@example.net"));
	// The command that fixes it can run.
	store
		.edit_rules("bob", |rules| {
			rules.clear_all();
			Ok(())
		})
		.expect("cleared");
	assert!(store.rules("bob").expect("dynamic").is_empty());
}

#[test]
fn a_key_that_is_not_a_list_stops_the_store_from_opening() {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::write(
		dir.path().join("accounts.toml"),
		"[[accounts]]\nname = \"bob\"\naddresses = [\"bob@example.org\"]\n\
		 password_hash = \"$argon2id$stub\"\n[accounts.rules]\nallow_form = [\"partner.example\"]\n",
	)
	.expect("accounts.toml");
	let error = AccountStore::open(
		dir.path(),
		vec!["example.org".to_string()],
		std::collections::HashMap::new(),
		vec![static_account()],
	)
	.expect_err("a misspelt list would allow everybody, so the file is refused");
	assert!(
		error
			.to_string()
			.contains("accounts.toml cannot be parsed at line "),
		"{error}"
	);
	assert!(!error.to_string().contains("partner.example"), "{error}");
}
