//! The list commands: what is written, what is reported, what a dry run
//! leaves alone and which accounts have lists at all.

use std::process::ExitCode;

use super::*;
use crate::config::Config;
use crate::directory_store::DynamicAccount;
use crate::smtp::auth::tests::base::{fixture_password, hash};

fn config(data_dir: &std::path::Path) -> Config {
	let toml = format!(
		"hostname = \"mail.example.org\"\ndata_dir = {:?}\ndomains = [\"example.org\"]\n",
		data_dir.display()
	);
	toml::from_str(&toml).expect("config parses")
}

/// A store holding the dynamic account `app`, without lists.
fn store_with_app(dir: &tempfile::TempDir) -> AccountStore {
	let config = config(dir.path());
	let store = AccountStore::open(
		dir.path(),
		config.domains.clone(),
		config.domain_aliases.clone(),
		config.accounts.clone(),
	)
	.expect("open store");
	store
		.add(DynamicAccount {
			name: "app".to_string(),
			addresses: vec!["app@example.org".to_string()],
			password_hash: hash(fixture_password()),
			..DynamicAccount::default()
		})
		.expect("add account");
	store
}

fn args(entries: &[&str], remove: bool, dry_run: bool) -> EntriesArgs {
	EntriesArgs {
		name: "app".to_string(),
		entries: entries.iter().map(|entry| entry.to_string()).collect(),
		remove,
		dry_run,
	}
}

fn edit(
	store: &AccountStore,
	list: RuleList,
	args: &EntriesArgs,
	json: bool,
) -> (ExitCode, String) {
	let mut out = Vec::new();
	let code = edit_list(store, list, args, &mut out, json);
	(code, String::from_utf8(out).expect("utf8"))
}

#[test]
fn an_entry_is_added_stored_and_shown() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_app(&dir);
	let (code, text) = edit(
		&store,
		RuleList::AllowFrom,
		&args(&["Partner.Example", "ceo@example.net"], false, false),
		false,
	);
	assert_eq!(code, ExitCode::SUCCESS);
	assert!(
		text.contains("allow_from: partner.example,ceo@example.net"),
		"{text}"
	);
	assert!(text.contains("deny_to: (none)"), "{text}");
	let held = store.rules("app").expect("a dynamic account has rules");
	assert_eq!(held.allow_from, ["partner.example", "ceo@example.net"]);
	let file = std::fs::read_to_string(store.store_path()).expect("accounts.toml");
	assert!(file.contains("allow_from"), "{file}");
	assert!(!file.contains("deny_to"), "{file}");
}

#[test]
fn the_same_entry_twice_reports_unchanged() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_app(&dir);
	let wanted = args(&["example.net"], false, false);
	let _ = edit(&store, RuleList::DenyFrom, &wanted, true);
	let (code, text) = edit(&store, RuleList::DenyFrom, &wanted, true);
	assert_eq!(code, ExitCode::SUCCESS);
	let value: Value = serde_json::from_str(&text).expect("one JSON object");
	assert_eq!(value["result"], "unchanged");
	assert_eq!(value["action"], "deny-from");
	assert_eq!(value["account"], "app");
	assert_eq!(value["rules"]["deny_from"], json!(["example.net"]));
	assert_eq!(value["rules"]["allow_to"], json!([]));
}

#[test]
fn remove_takes_the_entry_off_and_an_emptied_file_loses_the_key() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_app(&dir);
	let before = std::fs::read_to_string(store.store_path()).expect("accounts.toml");
	let _ = edit(
		&store,
		RuleList::DenyTo,
		&args(&["example.net"], false, false),
		false,
	);
	let (code, _) = edit(
		&store,
		RuleList::DenyTo,
		&args(&["example.net"], true, false),
		false,
	);
	assert_eq!(code, ExitCode::SUCCESS);
	assert!(store.rules("app").expect("rules").is_empty());
	let after = std::fs::read_to_string(store.store_path()).expect("accounts.toml");
	assert_eq!(before, after);
}

#[test]
fn a_dry_run_prints_the_result_and_writes_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_app(&dir);
	let before = std::fs::read_to_string(store.store_path()).expect("accounts.toml");
	let (code, text) = edit(
		&store,
		RuleList::AllowTo,
		&args(&["example.org"], false, true),
		false,
	);
	assert_eq!(code, ExitCode::SUCCESS);
	assert!(text.contains("would leave"), "{text}");
	assert!(text.contains("allow_to: example.org"), "{text}");
	assert!(store.rules("app").expect("rules").is_empty());
	assert_eq!(
		before,
		std::fs::read_to_string(store.store_path()).expect("accounts.toml")
	);
	let (_, json_text) = edit(
		&store,
		RuleList::AllowTo,
		&args(&["example.org"], false, true),
		true,
	);
	let value: Value = serde_json::from_str(&json_text).expect("one JSON object");
	assert_eq!(value["result"], "dry-run");
	assert_eq!(value["would_change"], true);
}

#[test]
fn a_bad_entry_is_refused_and_nothing_is_written() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_app(&dir);
	let (code, _) = edit(
		&store,
		RuleList::AllowFrom,
		&args(&["example.net", "not an address"], false, false),
		false,
	);
	assert_ne!(code, ExitCode::SUCCESS);
	assert!(store.rules("app").expect("rules").is_empty());
}

#[test]
fn only_a_dynamic_account_has_rules() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_app(&dir);
	let mut wanted = args(&["example.net"], false, false);
	wanted.name = "nobody".to_string();
	let (code, _) = edit(&store, RuleList::DenyFrom, &wanted, false);
	assert_ne!(code, ExitCode::SUCCESS);
	assert!(store.rules("nobody").is_none());
}

#[test]
fn clear_empties_one_list_or_all_of_them() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store_with_app(&dir);
	let _ = edit(
		&store,
		RuleList::AllowFrom,
		&args(&["a.example"], false, false),
		false,
	);
	let _ = edit(
		&store,
		RuleList::DenyTo,
		&args(&["b.example"], false, false),
		false,
	);
	let mut out = Vec::new();
	let one = RulesSubcommand::Clear {
		name: "app".to_string(),
		list: Some(RuleList::DenyTo),
		dry_run: false,
	};
	assert_eq!(clear(&store, one, &mut out, false), ExitCode::SUCCESS);
	let held = store.rules("app").expect("rules");
	assert_eq!(held.allow_from, ["a.example"]);
	assert!(held.deny_to.is_empty());
	let all = RulesSubcommand::Clear {
		name: "app".to_string(),
		list: None,
		dry_run: false,
	};
	assert_eq!(clear(&store, all, &mut out, false), ExitCode::SUCCESS);
	assert!(store.rules("app").expect("rules").is_empty());
}

#[test]
fn show_prints_the_lists_only_when_there_are_some() {
	let mut out = Vec::new();
	show_lines(&AddressRules::default(), &mut out);
	assert!(out.is_empty());
	let mut rules = AddressRules::default();
	rules
		.add(RuleList::DenyFrom, &["example.net".to_string()])
		.expect("valid");
	show_lines(&rules, &mut out);
	let text = String::from_utf8(out).expect("utf8");
	assert_eq!(
		text,
		"allow_from: (none)\nallow_to: (none)\ndeny_from: example.net\ndeny_to: (none)\n"
	);
}
