//! The orphan mailboxes finding, on fixture directories only.

use std::collections::BTreeSet;
use std::path::Path;

use super::Level;
use super::orphans::evaluate;

fn known(names: &[&str]) -> BTreeSet<String> {
	names.iter().map(|name| (*name).to_string()).collect()
}

fn mailbox(data_dir: &Path, name: &str) {
	std::fs::create_dir_all(data_dir.join("accounts").join(name)).expect("mailbox");
	std::fs::write(data_dir.join("accounts").join(name).join("note"), b"x").expect("file");
}

#[test]
fn no_accounts_directory_has_no_finding() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (items, summary) = evaluate(dir.path(), &known(&[]));
	assert!(items.is_empty());
	assert_eq!(summary, None);
}

#[test]
fn a_directory_of_every_account_has_no_finding() {
	let dir = tempfile::tempdir().expect("tempdir");
	mailbox(dir.path(), "alice");
	mailbox(dir.path(), "bob");
	let (items, summary) = evaluate(dir.path(), &known(&["alice", "bob", "carol"]));
	assert!(items.is_empty());
	assert_eq!(summary, None);
}

#[test]
fn a_directory_no_account_owns_warns_and_is_named() {
	let dir = tempfile::tempdir().expect("tempdir");
	mailbox(dir.path(), "alice");
	mailbox(dir.path(), "zed");
	mailbox(dir.path(), "mallory");
	let (items, summary) = evaluate(dir.path(), &known(&["alice"]));
	assert_eq!(
		summary.as_deref(),
		Some("2 orphan mailbox directories: mallory, zed")
	);
	assert_eq!(items.len(), 2);
	assert!(items.iter().all(|item| item.status == Level::Warn));
	assert!(
		items[0]
			.detail
			.contains("epistle account purge-trace -- 'mallory'")
	);
}

#[test]
fn a_loose_file_in_accounts_is_not_a_mailbox() {
	let dir = tempfile::tempdir().expect("tempdir");
	mailbox(dir.path(), "alice");
	std::fs::write(dir.path().join("accounts").join("notes"), b"x").expect("file");
	let (items, summary) = evaluate(dir.path(), &known(&["alice"]));
	assert!(items.is_empty());
	assert_eq!(summary, None);
}

#[test]
fn one_orphan_is_singular() {
	let dir = tempfile::tempdir().expect("tempdir");
	mailbox(dir.path(), "zed");
	let (_, summary) = evaluate(dir.path(), &known(&[]));
	assert_eq!(summary.as_deref(), Some("1 orphan mailbox directory: zed"));
}

#[test]
fn the_suggested_command_keeps_the_name_as_one_literal_argument() {
	use super::orphans::purge_command;
	assert_eq!(
		purge_command("bob;id"),
		"epistle account purge-trace -- 'bob;id'"
	);
	assert_eq!(purge_command("a b"), "epistle account purge-trace -- 'a b'");
	assert_eq!(
		purge_command("$(id)"),
		"epistle account purge-trace -- '$(id)'"
	);
	assert_eq!(purge_command("-rf"), "epistle account purge-trace -- '-rf'");
	assert_eq!(
		purge_command("it's"),
		"epistle account purge-trace -- 'it'\\''s'"
	);
}

#[test]
fn a_name_with_shell_characters_is_listed_with_the_quoted_command() {
	let dir = tempfile::tempdir().expect("tempdir");
	mailbox(dir.path(), "bob;id");
	let (items, _) = evaluate(dir.path(), &known(&[]));
	assert!(
		items[0]
			.detail
			.contains("`epistle account purge-trace -- 'bob;id'`"),
		"{}",
		items[0].detail
	);
}

#[test]
fn a_directory_with_no_file_in_it_is_not_an_orphan() {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::create_dir_all(dir.path().join("accounts/gone/new")).expect("empty tree");
	let (items, summary) = evaluate(dir.path(), &known(&[]));
	assert!(items.is_empty());
	assert_eq!(summary, None);
}
