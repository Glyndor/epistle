//! Removal of folders whose `new/` holds names the server does not write: an
//! uppercase message id, and a sidecar without its message.

use super::*;
use crate::imap::archive::{remove_folder, remove_message};

/// Make the mailbox `name` of alice and return its folder and messages dir.
fn folder(data_dir: &Path, name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
	mailbox::create(data_dir, "alice", name).expect("create");
	let messages = mailbox::mailbox_dir(data_dir, "alice", name).expect("messages dir");
	let folder = messages.parent().expect("folder").to_path_buf();
	(folder, messages)
}

#[test]
fn an_uppercase_message_name_keeps_the_folder_and_ends_the_removal() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (folder, messages) = folder(dir.path(), "Old");
	let id = Uuid::parse_str("00000000-0000-4000-8000-00000000000a").expect("id");
	std::fs::write(
		messages.join("00000000-0000-4000-8000-00000000000A.eml"),
		b"Subject: hi\r\n\r\nbody\r\n",
	)
	.expect("write message");
	let account = root(dir.path(), "alice");

	let (taken, result) = remove_folder(&account, &folder, &messages, "Old", 0, 1_000);

	let error = result.expect_err("the folder must not be removed");
	assert_eq!(
		error.to_string(),
		"a removed message is still in its folder"
	);
	assert_eq!(taken, vec![id]);
	assert!(folder.is_dir(), "the folder must be kept");
	assert!(
		messages
			.join("00000000-0000-4000-8000-00000000000A.eml")
			.is_file()
	);
}

#[test]
fn an_orphan_sidecar_does_not_stop_the_removal_of_its_folder() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (folder, messages) = folder(dir.path(), "Old");
	std::fs::write(
		messages.join("00000000-0000-4000-8000-000000000001.flags"),
		b"\\Seen\n",
	)
	.expect("write sidecar");
	let account = root(dir.path(), "alice");

	let (taken, result) = remove_folder(&account, &folder, &messages, "Old", 0, 1_000);

	result.expect("removal");
	assert!(taken.is_empty());
	assert!(
		!folder.exists(),
		"the folder must be gone, sidecar included"
	);
}

#[test]
fn removing_a_message_whose_body_is_gone_deletes_its_sidecar() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (_folder, messages) = folder(dir.path(), "Old");
	let id = Uuid::parse_str("00000000-0000-4000-8000-000000000002").expect("id");
	let flags = messages.join("00000000-0000-4000-8000-000000000002.flags");
	std::fs::write(&flags, b"\\Seen\n").expect("write sidecar");
	let account = root(dir.path(), "alice");

	let removed = remove_message(&account, &messages, "Old", id, 0, 1_000).expect("removal");

	assert!(!removed, "the body was gone already");
	assert!(!flags.exists(), "the sidecar must be deleted");
}
