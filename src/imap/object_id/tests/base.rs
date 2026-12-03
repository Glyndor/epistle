use super::super::{announce, mailbox_id, read, read_or_init};
use crate::util::path_component::{AccountName, AccountRoot, StateFile, state_file};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use uuid::Uuid;

fn root(data: &Path) -> AccountRoot {
	std::fs::create_dir_all(data.join("accounts/alice")).unwrap();
	AccountName::new("alice").unwrap().root(data).unwrap()
}

fn folder(root: &AccountRoot, name: &str) -> PathBuf {
	let dir = root.as_path().join("folders").join(name).join("new");
	std::fs::create_dir_all(&dir).unwrap();
	dir
}

#[test]
fn the_first_call_records_a_v7_uuid_that_every_later_call_returns() {
	let data = tempfile::tempdir().unwrap();
	let root = root(data.path());
	let dir = folder(&root, "box");

	let first = read_or_init(&dir, &root);

	assert_eq!(first.get_version_num(), 7);
	assert_eq!(read_or_init(&dir, &root), first);
	let file = dir.join(".mailbox-id");
	assert_eq!(
		Uuid::parse_str(std::fs::read_to_string(&file).unwrap().trim()).unwrap(),
		first
	);
	let mode = std::fs::metadata(&file).unwrap().permissions().mode();
	assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn a_recorded_id_is_never_rewritten() {
	let data = tempfile::tempdir().unwrap();
	let root = root(data.path());
	let dir = folder(&root, "box");
	let chosen = Uuid::now_v7();
	std::fs::write(dir.join(".mailbox-id"), chosen.to_string()).unwrap();

	assert_eq!(read_or_init(&dir, &root), chosen);
	assert_eq!(
		std::fs::read_to_string(dir.join(".mailbox-id")).unwrap(),
		chosen.to_string()
	);
}

#[test]
fn a_damaged_file_is_left_alone_and_the_call_still_answers() {
	let data = tempfile::tempdir().unwrap();
	let root = root(data.path());
	let dir = folder(&root, "box");
	std::fs::write(dir.join(".mailbox-id"), "not a uuid").unwrap();

	let id = read_or_init(&dir, &root);

	assert_eq!(id.get_version_num(), 7);
	assert_eq!(
		std::fs::read_to_string(dir.join(".mailbox-id")).unwrap(),
		"not a uuid"
	);
}

#[test]
fn two_mailboxes_get_two_ids() {
	let data = tempfile::tempdir().unwrap();
	let root = root(data.path());
	let one = read_or_init(&folder(&root, "one"), &root);
	let two = read_or_init(&folder(&root, "two"), &root);
	assert_ne!(one, two);
}

#[test]
fn concurrent_openers_of_one_new_mailbox_agree() {
	for _ in 0..20 {
		let data = tempfile::tempdir().unwrap();
		let root = root(data.path());
		let dir = folder(&root, "box");
		let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
		let handles: Vec<_> = (0..8)
			.map(|_| {
				let (barrier, root, dir) =
					(std::sync::Arc::clone(&barrier), root.clone(), dir.clone());
				std::thread::spawn(move || {
					barrier.wait();
					read_or_init(&dir, &root)
				})
			})
			.collect();
		let ids: std::collections::HashSet<Uuid> =
			handles.into_iter().map(|h| h.join().unwrap()).collect();
		assert_eq!(ids.len(), 1, "{ids:?}");
		assert_eq!(read_or_init(&dir, &root), *ids.iter().next().unwrap());
	}
}

#[test]
fn a_mailbox_without_a_directory_records_nothing() {
	let data = tempfile::tempdir().unwrap();
	let root = root(data.path());
	let dir = root.as_path().join("folders").join("gone").join("new");

	let id = read_or_init(&dir, &root);

	assert_eq!(id.get_version_num(), 7);
	assert!(!dir.exists());
}

#[test]
fn a_file_linked_out_of_the_data_directory_is_neither_read_nor_written() {
	let guard = tempfile::tempdir().unwrap();
	let data = guard.path().join("data");
	let outside = guard.path().join("outside");
	std::fs::create_dir_all(&data).unwrap();
	let planted = Uuid::now_v7();
	std::fs::write(&outside, planted.to_string()).unwrap();
	let root = root(&data);
	let dir = folder(&root, "box");
	symlink(&outside, dir.join(".mailbox-id")).unwrap();

	let id = read_or_init(&dir, &root);

	assert_ne!(id, planted);
	assert_eq!(
		std::fs::read_to_string(&outside).unwrap(),
		planted.to_string()
	);
}

#[test]
fn a_mailbox_linked_out_of_the_data_directory_records_nothing_outside() {
	let guard = tempfile::tempdir().unwrap();
	let data = guard.path().join("data");
	let outside = guard.path().join("outside");
	std::fs::create_dir_all(data.join("accounts/alice/folders")).unwrap();
	std::fs::create_dir_all(outside.join("new")).unwrap();
	let root = AccountName::new("alice").unwrap().root(&data).unwrap();
	let mailbox = root.as_path().join("folders").join("box");
	symlink(&outside, &mailbox).unwrap();

	let _ = read_or_init(&mailbox.join("new"), &root);

	assert_eq!(std::fs::read_dir(outside.join("new")).unwrap().count(), 0);
}

#[test]
fn the_announced_text_is_32_lower_case_hex_characters() {
	let id = Uuid::now_v7();
	let text = announce(id);
	assert_eq!(text.len(), 32);
	assert!(
		text.bytes()
			.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
	);
	assert_eq!(Uuid::parse_str(&text).unwrap(), id);
}

#[test]
fn mailbox_id_answers_what_a_snapshot_announces() {
	let data = tempfile::tempdir().unwrap();
	crate::imap::mailbox::create(data.path(), "alice", "box").unwrap();

	let id = mailbox_id(data.path(), "alice", "box").unwrap();

	let snapshot = crate::imap::mailbox::Snapshot::open(
		data.path(),
		"alice",
		"box",
		&crate::storage::MessageCrypto::disabled(),
	)
	.unwrap();
	assert_eq!(snapshot.mailbox_id(), id);
}

#[test]
fn mailbox_id_survives_a_rename_and_changes_after_a_delete() {
	let data = tempfile::tempdir().unwrap();
	crate::imap::mailbox::create(data.path(), "alice", "box").unwrap();
	let before = mailbox_id(data.path(), "alice", "box").unwrap();

	crate::imap::mailbox::rename(data.path(), "alice", "box", "moved").unwrap();
	assert_eq!(mailbox_id(data.path(), "alice", "moved").unwrap(), before);

	crate::imap::mailbox::delete(data.path(), "alice", "moved").unwrap();
	crate::imap::mailbox::create(data.path(), "alice", "moved").unwrap();
	assert_ne!(mailbox_id(data.path(), "alice", "moved").unwrap(), before);
}

#[test]
fn mailbox_id_refuses_an_invalid_name() {
	let data = tempfile::tempdir().unwrap();
	assert!(mailbox_id(data.path(), "alice", "../escape").is_err());
	assert!(mailbox_id(data.path(), "../alice", "box").is_err());
}

#[test]
fn read_ignores_a_nil_uuid() {
	let data = tempfile::tempdir().unwrap();
	let root = root(data.path());
	let dir = folder(&root, "box");
	std::fs::write(dir.join(".mailbox-id"), Uuid::nil().to_string()).unwrap();
	let path = state_file(&dir, StateFile::MailboxId).unwrap();
	assert_eq!(read(&root, &path), None);
}
