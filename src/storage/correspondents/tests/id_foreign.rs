//! A folder a previous owner of the name left, a tag nobody can read and a
//! registry that cannot be read: what reads, dry runs and writes do with them.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use super::id::{archived, folder, register, tag, tag_file};
use super::*;
use crate::directory_store::AccountId;

/// Everything under `dir`: path, content (the target of a link) and
/// modification time, in a fixed order.
fn snapshot(dir: &Path) -> Vec<(PathBuf, Vec<u8>, SystemTime)> {
	fn walk(dir: &Path, out: &mut Vec<(PathBuf, Vec<u8>, SystemTime)>) {
		let mut entries: Vec<_> = std::fs::read_dir(dir).expect("dir").flatten().collect();
		entries.sort_by_key(|entry| entry.path());
		for entry in entries {
			let path = entry.path();
			let meta = std::fs::symlink_metadata(&path).expect("metadata");
			let modified = meta.modified().expect("mtime");
			if meta.is_dir() {
				out.push((path.clone(), Vec::new(), modified));
				walk(&path, out);
			} else if meta.is_symlink() {
				let target = std::fs::read_link(&path).expect("link");
				out.push((path, target.into_os_string().into_encoded_bytes(), modified));
			} else {
				out.push((path.clone(), std::fs::read(&path).expect("read"), modified));
			}
		}
	}
	let mut out = Vec::new();
	walk(dir, &mut out);
	out
}

/// A store with a folder of the account "alice" tagged with `previous`, and
/// the registry now giving the name to `successor`.
fn left_behind(dir: &Path) -> (CorrespondentStore, AccountId, AccountId) {
	let store = CorrespondentStore::open(dir).expect("store");
	let previous = AccountId::new();
	register(dir, "alice", previous);
	store.record("alice", &["bob@example.net"]).expect("record");
	let successor = AccountId::new();
	register(dir, "alice", successor);
	(store, previous, successor)
}

#[test]
fn a_folder_of_a_previous_owner_gives_no_trust_and_no_count_and_is_not_moved() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, previous, _) = left_behind(dir.path());
	assert!(!store.knows("alice", "bob@example.net"));
	assert_eq!(store.new_in_last_day("alice").expect("count"), 0);
	assert_eq!(
		store
			.unknown_count("alice", &["bob@example.net"])
			.expect("unknown"),
		1
	);
	assert!(folder(dir.path(), "alice").is_dir());
	assert_eq!(tag(dir.path(), "alice"), Some(format!("{previous}\n")));
	assert_eq!(archived(dir.path()), 0, "a read moves nothing");
}

#[test]
fn a_preview_changes_nothing_on_disk_and_answers_as_the_send_will() {
	let recipients = ["bob@example.net", "carol@example.net"];
	// A folder of a previous owner.
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, previous, _) = left_behind(dir.path());
	let before = snapshot(dir.path());
	let preview = store
		.preview_new_recipient_cap("alice", &recipients, Some(5))
		.expect("preview");
	assert_eq!(preview, CapOutcome::Allowed { new: 2 });
	assert_eq!(snapshot(dir.path()), before);
	assert_eq!(tag(dir.path(), "alice"), Some(format!("{previous}\n")));
	let sent = store
		.enforce_new_recipient_cap("alice", &recipients, Some(5))
		.expect("send");
	assert_eq!(sent, preview);

	// A legacy folder, with entries and without a tag.
	let legacy = tempfile::tempdir().expect("tempdir");
	let store = CorrespondentStore::open(legacy.path()).expect("store");
	store.record("alice", &["bob@example.net"]).expect("record");
	register(legacy.path(), "alice", AccountId::new());
	let before = snapshot(legacy.path());
	let preview = store
		.preview_new_recipient_cap("alice", &recipients, Some(5))
		.expect("preview");
	assert_eq!(preview, CapOutcome::Allowed { new: 1 });
	assert_eq!(snapshot(legacy.path()), before);
	assert_eq!(tag(legacy.path(), "alice"), None);
}

#[test]
fn a_tag_that_cannot_be_read_stops_the_write_and_is_left_alone() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, _, _) = left_behind(dir.path());
	std::fs::write(tag_file(dir.path(), "alice"), "not-an-id\n").expect("tag");
	let before = snapshot(dir.path());
	assert!(store.record("alice", &["carol@example.net"]).is_err());
	assert!(
		store
			.enforce_new_recipient_cap("alice", &["carol@example.net"], Some(5))
			.is_err()
	);
	assert_eq!(snapshot(dir.path()), before, "nothing was written or moved");
	assert!(!store.knows("alice", "bob@example.net"));
	assert_eq!(archived(dir.path()), 0);
}

#[test]
fn removing_the_account_with_a_tag_that_cannot_be_read_moves_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, _, _) = left_behind(dir.path());
	std::fs::write(tag_file(dir.path(), "alice"), "not-an-id\n").expect("tag");
	let before = snapshot(dir.path());
	assert!(store.remove_all_for("alice").is_err());
	assert_eq!(snapshot(dir.path()), before);
	assert_eq!(archived(dir.path()), 0);
}

#[test]
fn a_tag_the_process_may_not_open_is_not_overwritten() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, _, _) = left_behind(dir.path());
	let path = tag_file(dir.path(), "alice");
	let held = tag(dir.path(), "alice");
	std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).expect("chmod");
	if std::fs::read(&path).is_ok() {
		// A process that ignores file modes (root) cannot be refused.
		return;
	}
	assert!(store.record("alice", &["carol@example.net"]).is_err());
	std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
	assert_eq!(tag(dir.path(), "alice"), held, "the tag keeps what it held");
	assert_eq!(archived(dir.path()), 0);
}

#[test]
fn a_registry_that_cannot_be_read_stops_the_write_and_gives_no_trust() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, _, _) = left_behind(dir.path());
	std::fs::write(dir.path().join("account-ids.toml"), "[[account\n").expect("registry");
	let before = snapshot(dir.path());
	assert!(store.record("alice", &["carol@example.net"]).is_err());
	assert!(
		store
			.preview_new_recipient_cap("alice", &["carol@example.net"], Some(5))
			.is_err()
	);
	assert!(!store.knows("alice", "bob@example.net"));
	assert_eq!(snapshot(dir.path()), before);
}

#[test]
fn an_orphans_link_that_leaves_the_data_directory_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let outside = tempfile::tempdir().expect("outside");
	let (store, previous, _) = left_behind(dir.path());
	std::os::unix::fs::symlink(
		outside.path(),
		dir.path().join("correspondents").join("orphans"),
	)
	.expect("link");
	let before = snapshot(dir.path());
	assert!(
		store
			.enforce_new_recipient_cap("alice", &["carol@example.net"], Some(5))
			.is_err()
	);
	assert_eq!(
		std::fs::read_dir(outside.path()).expect("outside").count(),
		0,
		"nothing was moved out of the data directory"
	);
	assert_eq!(snapshot(dir.path()), before);
	assert!(folder(dir.path(), "alice").is_dir());
	assert_eq!(tag(dir.path(), "alice"), Some(format!("{previous}\n")));
}
