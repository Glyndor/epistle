//! DELETE refusals: a name that is not a folder, INBOX in any case, and a
//! folder that does not exist. None of them may touch a message or journal
//! a removal.

use super::*;
use crate::imap::changelog;

/// Write `count` messages straight into the INBOX of alice, as a delivery would.
fn inbox_with(dir: &Path, count: usize) -> Vec<PathBuf> {
	let new_dir = dir.join("accounts").join("alice").join("new");
	std::fs::create_dir_all(&new_dir).expect("create dirs");
	(0..count)
		.map(|n| {
			let path = new_dir.join(format!("{}.eml", Uuid::now_v7()));
			std::fs::write(&path, format!("Subject: {n}\r\n\r\nbody\r\n")).expect("write");
			path
		})
		.collect()
}

#[test]
fn inbox_in_lower_case_is_refused_and_keeps_its_messages() {
	let dir = tempfile::tempdir().expect("tempdir");
	let messages = inbox_with(dir.path(), 1);
	let error = delete(dir.path(), "alice", "inbox", 0).expect_err("refused");
	assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
	assert!(
		messages[0].is_file(),
		"the INBOX message must not be removed"
	);
}

#[test]
fn inbox_is_refused_with_two_messages_and_journals_no_removal() {
	let dir = tempfile::tempdir().expect("tempdir");
	let messages = inbox_with(dir.path(), 2);
	let root = dir.path().join("accounts").join("alice");
	let before = changelog::current(&root).expect("current");
	let error = delete(dir.path(), "alice", "INBOX", 0).expect_err("refused");
	assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
	for message in &messages {
		assert!(message.is_file(), "{} must stay", message.display());
	}
	let (_, entries) = changelog::since(&root, before.epoch, before.current).expect("since");
	assert!(entries.is_empty(), "no removal may be journaled");
}

#[test]
fn a_missing_folder_is_not_found_and_journals_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	inbox_with(dir.path(), 1);
	let root = dir.path().join("accounts").join("alice");
	let before = changelog::current(&root).expect("current");
	let error = delete(dir.path(), "alice", "Ghost", 0).expect_err("not found");
	assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
	let (_, entries) = changelog::since(&root, before.epoch, before.current).expect("since");
	assert!(entries.is_empty(), "no removal may be journaled");
}
