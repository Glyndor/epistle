//! The rules of an alias: who may write to it.

use super::*;
use crate::address_rules::RuleList;
use crate::aliases::edit::RulesEdit;

fn rules_change(address: &str, edit: RulesEdit) -> Change {
	Change::Rules {
		address: address.into(),
		edit,
	}
}

fn allow(address: &str, entries: &[&str]) -> Change {
	rules_change(
		address,
		RulesEdit::Add {
			list: RuleList::AllowFrom,
			entries: entries.iter().map(|entry| entry.to_string()).collect(),
		},
	)
}

#[test]
fn entries_are_added_in_canonical_form_and_written_with_the_alias() {
	let (_dir, config) = setup("");
	operator_made(&config, "team@example.org", &["alice@example.org"]);
	let committed = edit::commit(
		&config,
		&allow("team@example.org", &["Partner.Example", "ceo@example.net"]),
		&Origin::Operator,
	)
	.expect("added");
	assert!(committed.changed);
	let text = std::fs::read_to_string(&committed.path).expect("the state file");
	assert!(text.contains("allow_from"), "{text}");
	assert!(text.contains("partner.example"), "{text}");
	assert!(!text.contains("Partner"), "{text}");
}

#[test]
fn the_same_entry_again_changes_nothing() {
	let (_dir, config) = setup("");
	operator_made(&config, "team@example.org", &["alice@example.org"]);
	let change = allow("team@example.org", &["partner.example"]);
	edit::commit(&config, &change, &Origin::Operator).expect("first");
	let again = edit::commit(&config, &change, &Origin::Operator).expect("second");
	assert!(!again.changed);
}

#[test]
fn an_alias_without_rules_keeps_a_file_without_the_keys() {
	let (_dir, config) = setup("");
	operator_made(&config, "team@example.org", &["alice@example.org"]);
	let path = crate::aliases::path(&config.data_dir);
	let before = std::fs::read_to_string(&path).expect("the state file");
	assert!(!before.contains("rules"), "{before}");
	edit::commit(
		&config,
		&allow("team@example.org", &["partner.example"]),
		&Origin::Operator,
	)
	.expect("added");
	edit::commit(
		&config,
		&rules_change("team@example.org", RulesEdit::Clear { list: None }),
		&Origin::Operator,
	)
	.expect("cleared");
	assert_eq!(
		before,
		std::fs::read_to_string(&path).expect("the state file")
	);
}

#[test]
fn an_unknown_alias_is_not_found() {
	let (_dir, config) = setup("");
	let error = refused(
		&config,
		&allow("ghost@example.org", &["partner.example"]),
		&Origin::Operator,
	);
	assert!(matches!(error, AliasError::NotFound(_)), "{error}");
}

#[test]
fn a_bad_entry_is_refused() {
	let (_dir, config) = setup("");
	operator_made(&config, "team@example.org", &["alice@example.org"]);
	let error = refused(
		&config,
		&allow("team@example.org", &["not an address"]),
		&Origin::Operator,
	);
	assert!(matches!(error, AliasError::Invalid(_)), "{error}");
}

#[test]
fn an_alias_has_no_lists_about_recipients() {
	let (_dir, config) = setup("");
	operator_made(&config, "team@example.org", &["alice@example.org"]);
	for list in [RuleList::AllowTo, RuleList::DenyTo] {
		let add = rules_change(
			"team@example.org",
			RulesEdit::Add {
				list,
				entries: vec!["example.net".to_string()],
			},
		);
		let error = refused(&config, &add, &Origin::Operator);
		assert!(
			matches!(&error, AliasError::Invalid(message) if message.contains(list.flag())),
			"{error}"
		);
	}
}

#[test]
fn a_key_cannot_reach_the_rules_of_another_domains_alias() {
	let (_dir, config) = setup("");
	operator_made(&config, "team@example.org", &["alice@example.org"]);
	let error = refused(
		&config,
		&allow("team@example.org", &["partner.example"]),
		&key(Some(&["example.net"])),
	);
	assert!(matches!(error, AliasError::NotFound(_)), "{error}");
}
