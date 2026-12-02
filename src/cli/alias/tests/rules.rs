//! `epistle alias rules`: the change each action makes and what `show` prints.

use std::io::Write;

use super::super::rules::{EntriesArgs, RulesSubcommand, change_of};
use super::*;
use crate::address_rules::RuleList;
use crate::aliases::Change;
use crate::aliases::edit::RulesEdit;
use crate::config::Config;

fn entries(remove: bool) -> EntriesArgs {
	EntriesArgs {
		address: "team@example.org".to_string(),
		entries: vec!["partner.example".to_string(), "ceo@example.net".to_string()],
		remove,
	}
}

fn wanted(edit: RulesEdit) -> Change {
	Change::Rules {
		address: "team@example.org".to_string(),
		edit,
	}
}

#[test]
fn allow_from_adds_and_with_remove_takes_off() {
	let (address, change, verb) = change_of(RulesSubcommand::AllowFrom(entries(false)));
	assert_eq!(address, "team@example.org");
	assert_eq!(verb, "rules changed");
	assert_eq!(
		change,
		wanted(RulesEdit::Add {
			list: RuleList::AllowFrom,
			entries: entries(false).entries,
		})
	);
	let (_, change, _) = change_of(RulesSubcommand::AllowFrom(entries(true)));
	assert_eq!(
		change,
		wanted(RulesEdit::Remove {
			list: RuleList::AllowFrom,
			entries: entries(true).entries,
		})
	);
}

#[test]
fn deny_from_names_the_other_list() {
	let (_, change, _) = change_of(RulesSubcommand::DenyFrom(entries(false)));
	assert_eq!(
		change,
		wanted(RulesEdit::Add {
			list: RuleList::DenyFrom,
			entries: entries(false).entries,
		})
	);
}

#[test]
fn clear_names_one_list_or_none() {
	let clear = |list| RulesSubcommand::Clear {
		address: "team@example.org".to_string(),
		list,
	};
	let (_, change, verb) = change_of(clear(None));
	assert_eq!(change, wanted(RulesEdit::Clear { list: None }));
	assert_eq!(verb, "rules cleared");
	let (_, change, _) = change_of(clear(Some(RuleList::DenyFrom)));
	assert_eq!(
		change,
		wanted(RulesEdit::Clear {
			list: Some(RuleList::DenyFrom)
		})
	);
}

fn try_config(extra: &str) -> Result<(tempfile::TempDir, Config), crate::config::ConfigError> {
	let dir = tempfile::tempdir().unwrap();
	let mut file = tempfile::NamedTempFile::new_in(dir.path()).unwrap();
	writeln!(
		file,
		"hostname = \"mail.example.org\"\ndata_dir = {:?}\ndomains = [\"example.org\"]\n{extra}\n",
		dir.path().canonicalize().unwrap().to_string_lossy()
	)
	.unwrap();
	file.flush().unwrap();
	Config::load(file.path()).map(|config| (dir, config))
}

fn config_with(extra: &str) -> (tempfile::TempDir, Config) {
	try_config(extra).expect("config must load")
}

const TEAM: &str = "[[alias]]\naddress = \"team@example.org\"\nmembers = [\"alice@example.org\"]\n";

#[test]
fn show_prints_the_lists_only_when_the_alias_has_rules() {
	let (_dir, config) = config_with(TEAM);
	let mut out = Vec::new();
	show(&config, "team@example.org", false, &mut out).expect("show");
	let text = String::from_utf8(out).unwrap();
	assert!(!text.contains("allow_from"), "{text}");
	let (_dir, config) = config_with(&format!(
		"{TEAM}[alias.rules]\nallow_from = [\"partner.example\"]\n"
	));
	let mut out = Vec::new();
	show(&config, "team@example.org", false, &mut out).expect("show");
	let text = String::from_utf8(out).unwrap();
	assert!(text.contains("allow_from\tpartner.example"), "{text}");
	assert!(text.contains("deny_from\t(none)"), "{text}");
	let mut out = Vec::new();
	show(&config, "team@example.org", true, &mut out).expect("show");
	let value: serde_json::Value = serde_json::from_slice(&out).expect("one JSON object");
	assert_eq!(
		value["rules"]["allow_from"],
		serde_json::json!(["partner.example"])
	);
}

#[test]
fn rules_about_recipients_are_refused_when_the_alias_loads() {
	let result = try_config(&format!(
		"{TEAM}[alias.rules]\ndeny_to = [\"example.net\"]\n"
	));
	let error = result.expect_err("the configuration must not load");
	assert!(error.to_string().contains("deny_to"), "{error}");
}
