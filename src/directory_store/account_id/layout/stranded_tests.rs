//! A folder that may be the account's is never taken from it in silence: the
//! link stays and the command that gives the folder back is reported.

use std::path::{Path, PathBuf};

use super::holder_tests::{add, data_dir, id_of, open, put, reads, stale_link};
use super::*;
use crate::directory_store::AccountStore;
use crate::util::path_component::linked_id;

#[test]
fn a_folder_of_the_name_that_nothing_retired_keeps_its_link_and_has_a_command() {
	let (_guard, data) = data_dir();
	let store = open(&data);
	let folder = stale_link(&data, &store);
	std::fs::remove_file(folder.join(".retired")).expect("never retired");
	let led = linked_id(&data.join("accounts/alice"));
	let accounts = store.accounts_with_ids();

	adopt(&data, &accounts).expect("start");

	assert_eq!(linked_id(&data.join("accounts/alice")), led, "link removed");
	let found = stranded(&data).expect("status");
	assert_eq!(found.len(), 1);
	assert_eq!(found[0].name, "alice");

	run(found[0].command.as_deref().expect("command"));
	adopt(&data, &accounts).expect("start again");

	assert!(reads(&data, "alice", "old"));
	assert!(stranded(&data).expect("status").is_empty());
}

fn run(command: &str) {
	let ran = std::process::Command::new("sh")
		.args(["-c", command])
		.status()
		.expect("sh");
	assert!(ran.success(), "{command}");
}

/// The folder of an earlier holder of `alice` that nothing retired, and the
/// folder of the identifier held now.
fn two_folders(data: &Path, store: &AccountStore) -> (PathBuf, PathBuf) {
	let old = stale_link(data, store);
	std::fs::remove_file(old.join(".retired")).expect("never retired");
	let held = old.with_file_name(id_of(store).to_string());
	std::fs::create_dir_all(held.join("new")).expect("held");
	(old, held)
}

#[test]
fn two_folders_with_mail_get_no_command_and_both_stay() {
	let (_guard, data) = data_dir();
	let store = open(&data);
	let (old, held) = two_folders(&data, &store);
	put(&held, "new");

	adopt(&data, &store.accounts_with_ids()).expect("start");

	let found = stranded(&data).expect("status");
	assert_eq!(found.len(), 1);
	assert!(found[0].command.is_none(), "{:?}", found[0].command);
	assert!(!found[0].folders.command_offered);
	assert_eq!(found[0].folders.recorded.messages, Some(1));
	assert_eq!(found[0].folders.held.messages, Some(1));
	assert!(found[0].folders.held.newest.is_some());
	let report = found[0].report();
	assert!(report.contains("no command is offered"), "{report}");
	assert!(old.join("new/old.eml").is_file());
	assert!(held.join("new/new.eml").is_file());
}

#[test]
fn an_empty_folder_of_the_held_identifier_is_moved_aside_by_the_command() {
	let (_guard, data) = data_dir();
	let store = open(&data);
	let (_old, held) = two_folders(&data, &store);
	let accounts = store.accounts_with_ids();
	adopt(&data, &accounts).expect("start");

	let found = stranded(&data).expect("status");
	assert!(found[0].report().contains("same person's account"));
	run(found[0].command.as_deref().expect("command"));
	adopt(&data, &accounts).expect("start again");

	assert!(reads(&data, "alice", "old"));
	assert!(
		held.with_extension("new").is_dir(),
		"moved aside, not deleted"
	);
}

#[test]
fn a_reused_name_gets_no_command_once_the_new_holder_has_a_message() {
	let (_guard, data) = data_dir();
	let store = open(&data);
	let (_old, held) = two_folders(&data, &store);
	std::fs::remove_file(data.join("account-ids.toml")).expect("lost registry");
	assert!(stranded(&data).expect("status")[0].command.is_some());

	put(&held, "first");

	assert!(stranded(&data).expect("status")[0].command.is_none());
}

#[test]
fn nothing_moves_while_the_registry_cannot_be_parsed() {
	let (_guard, data) = data_dir();
	let store = open(&data);
	add(&store).expect("add");
	let accounts = store.accounts_with_ids();
	let _ = std::fs::remove_file(data.join("accounts/alice"));
	put(&data.join("accounts/alice"), "old");
	std::fs::write(data.join("account-ids.toml"), "not = [toml").expect("damage");

	assert!(!pending(&data, &accounts).expect("pending"));
	assert_eq!(adopt(&data, &accounts).expect("start"), 0);

	let folder = std::fs::symlink_metadata(data.join("accounts/alice")).expect("folder");
	assert!(folder.is_dir());
	assert!(repair(&data).contains("account-ids.toml.damaged"));
}
