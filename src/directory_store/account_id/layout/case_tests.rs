//! Links, records and counts in data directories that were left half made or
//! changed by hand.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use super::holder_tests::{data_dir, open, put, stale_link};
use super::holding::Holding;
use super::*;
use crate::util::path_component::unlink_account;

/// A marked container with the folder of `id`, which records `alice`.
fn recorded_folder(data: &Path, id: AccountId) -> PathBuf {
	let container = data.join("accounts").join(BY_ID);
	let folder = container.join(id.to_string());
	put(&folder, "kept");
	std::fs::write(container.join(CONTAINER_MARK), "").expect("mark");
	std::fs::write(folder.join(NAME_RECORD), "alice\n").expect("record");
	folder
}

fn link_to(data: &Path, name: &str, id: AccountId) {
	std::os::unix::fs::symlink(format!("{BY_ID}/{id}"), data.join("accounts").join(name))
		.expect("link");
}

fn absent(path: &Path) -> bool {
	std::fs::symlink_metadata(path).is_err()
}

#[test]
fn a_missing_link_to_the_folder_that_records_the_name_is_pending() {
	let (_guard, data) = data_dir();
	let id = AccountId::new();
	recorded_folder(&data, id);
	let accounts = [("alice".to_string(), id)];

	assert!(pending(&data, &accounts).expect("pending"));
	adopt(&data, &accounts).expect("start");

	assert_eq!(
		linked_id(&data.join("accounts/alice")),
		Some(id.to_string())
	);
	assert!(!pending(&data, &accounts).expect("pending"));
}

#[test]
fn of_two_folders_that_record_one_name_the_held_one_is_linked() {
	let (_guard, data) = data_dir();
	let (held, other) = (AccountId::new(), AccountId::new());
	recorded_folder(&data, held);
	let kept = recorded_folder(&data, other);

	relink(&data, &[("alice".to_string(), held)]).expect("relink");

	let led = linked_id(&data.join("accounts/alice"));
	assert_eq!(led, Some(held.to_string()));
	assert!(kept.join("new/kept.eml").is_file());
}

#[test]
fn going_back_removes_a_link_to_a_folder_that_was_deleted() {
	let (_guard, data) = data_dir();
	let container = data.join("accounts").join(BY_ID);
	std::fs::create_dir_all(&container).expect("container");
	std::fs::write(container.join(CONTAINER_MARK), "").expect("mark");
	link_to(&data, "alice", AccountId::new());

	assert_eq!(give_back(&data).expect("back"), 0);

	assert!(absent(&data.join("accounts/alice")));
}

#[test]
fn going_back_keeps_the_container_that_still_holds_a_folder() {
	let (_guard, data) = data_dir();
	let accounts = ["alice", "bob"].map(|name| {
		put(&data.join("accounts").join(name), name);
		(name.to_string(), AccountId::new())
	});
	assert_eq!(adopt(&data, &accounts).expect("move"), 2);
	let unknown = data
		.join("accounts")
		.join(BY_ID)
		.join(AccountId::new().to_string());
	put(&unknown, "unknown");

	assert_eq!(give_back(&data).expect("back"), 2);

	for name in ["alice", "bob"] {
		let at = data.join("accounts").join(name);
		assert!(!at.is_symlink() && at.join(format!("new/{name}.eml")).is_file());
	}
	assert!(unknown.join("new/unknown.eml").is_file());
}

#[test]
fn a_record_that_is_a_link_is_not_read() {
	let (_guard, data) = data_dir();
	let id = AccountId::new();
	let folder = recorded_folder(&data, id);
	let elsewhere = data.join("elsewhere");
	std::fs::write(&elsewhere, "alice\n").expect("target");
	std::fs::remove_file(folder.join(NAME_RECORD)).expect("record");
	std::os::unix::fs::symlink(&elsewhere, folder.join(NAME_RECORD)).expect("link");

	assert_eq!(read_record(&folder), None);
	relink(&data, &[("alice".to_string(), id)]).expect("relink");
	assert!(absent(&data.join("accounts/alice")));
}

#[test]
fn a_linked_folder_with_mail_is_not_unlinked() {
	let (_guard, data) = data_dir();
	let id = AccountId::new();
	recorded_folder(&data, id);
	link_to(&data, "alice", id);

	let refused = unlink_account(&data, "alice").expect_err("refused");

	assert_eq!(refused.kind(), ErrorKind::DirectoryNotEmpty);
	assert_eq!(
		linked_id(&data.join("accounts/alice")),
		Some(id.to_string())
	);
}

#[test]
fn a_folder_with_a_link_inside_is_not_counted_and_gets_no_command() {
	let (_guard, data) = data_dir();
	let store = open(&data);
	let old = stale_link(&data, &store);
	std::fs::remove_file(old.join(".retired")).expect("never retired");
	let held = old.with_file_name(super::holder_tests::id_of(&store).to_string());
	std::fs::create_dir_all(held.join("new")).expect("held");
	std::os::unix::fs::symlink("new", held.join("alias")).expect("link");

	let counted = Holding::of(&held);
	assert_eq!(counted.messages, None);
	assert!(counted.describe().contains("messages could not be counted"));
	assert!(stranded(&data).expect("status")[0].command.is_none());
}

#[test]
fn with_no_folder_of_the_held_identifier_the_command_puts_the_mail_there() {
	let (_guard, data) = data_dir();
	let store = open(&data);
	let old = stale_link(&data, &store);
	std::fs::remove_file(old.join(".retired")).expect("never retired");
	let held = old.with_file_name(super::holder_tests::id_of(&store).to_string());

	let found = stranded(&data).expect("status");
	let command = found[0].command.as_deref().expect("command");
	assert!(!command.contains(".new"), "{command}");
	let ran = std::process::Command::new("sh")
		.args(["-c", command])
		.status()
		.expect("sh");

	assert!(ran.success(), "{command}");
	assert!(held.join("new/old.eml").is_file());
}

#[test]
fn a_folder_with_too_many_entries_is_not_counted() {
	let (_guard, data) = data_dir();
	for entry in 0..200_001 {
		std::fs::File::create(data.join(entry.to_string())).expect("entry");
	}

	assert_eq!(Holding::of(&data).messages, None);
}

#[test]
fn a_container_that_is_a_link_is_an_error_for_the_links() {
	let (_guard, data) = data_dir();
	std::fs::create_dir_all(data.join("accounts")).expect("accounts");
	std::fs::create_dir_all(data.join("outside")).expect("outside");
	std::os::unix::fs::symlink("../outside", data.join("accounts").join(BY_ID)).expect("link");

	let error = misled(&data).expect_err("refused");

	assert_eq!(error.kind(), ErrorKind::InvalidInput);
}

#[test]
fn an_account_file_that_cannot_be_parsed_is_reported_without_its_names() {
	let (_guard, data) = data_dir();
	let path = data.join(crate::directory_store::DYNAMIC_FILE);
	let missing = super::super::startup::dynamic_on_disk(&path).expect("no file");
	assert!(missing.is_empty());
	std::fs::write(&path, "[[accounts]]\nname = \"alice@example.org\n").expect("damage");

	let error = super::super::startup::dynamic_on_disk(&path).expect_err("broken");

	let said = format!("{error} {error:?}");
	assert!(said.contains("accounts.toml cannot be parsed"), "{said}");
	assert!(!said.contains("alice@example.org"), "{said}");
}
