//! The `<digest>.account-id` tag beside an account's correspondent folder.

use std::path::{Path, PathBuf};

use super::*;
use crate::directory_store::AccountId;
use crate::util::path_component::DigestName;

/// Write the registry the stores read the identifier from. It goes through a
/// staging file and a rename, as the server writes it, so that the reader
/// sees a new file whatever the clock resolution is.
pub(super) fn register(data_dir: &Path, name: &str, id: AccountId) {
	let text = format!(
		"[[account]]\nid = \"{id}\"\nname = \"{name}\"\nsource = \"dynamic\"\ncreated_at = \"2026-12-02T10:00:00Z\"\n"
	);
	let staged = data_dir.join(format!(".account-ids.{}.tmp", uuid::Uuid::now_v7()));
	std::fs::write(&staged, text).expect("staged registry");
	std::fs::rename(staged, data_dir.join("account-ids.toml")).expect("registry");
}

pub(super) fn folder(data_dir: &Path, account: &str) -> PathBuf {
	DigestName::of(account)
		.in_dir(&data_dir.join("correspondents"))
		.expect("folder")
}

pub(super) fn tag_file(data_dir: &Path, account: &str) -> PathBuf {
	let mut name = folder(data_dir, account).into_os_string();
	name.push(".account-id");
	PathBuf::from(name)
}

pub(super) fn tag(data_dir: &Path, account: &str) -> Option<String> {
	std::fs::read_to_string(tag_file(data_dir, account)).ok()
}

pub(super) fn archived(data_dir: &Path) -> usize {
	std::fs::read_dir(data_dir.join("correspondents").join("orphans"))
		.map_or(0, |entries| entries.flatten().count())
}

#[test]
fn the_identifier_is_written_next_to_the_name() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = AccountId::new();
	register(dir.path(), "alice", id);
	let store = CorrespondentStore::open(dir.path()).expect("store");
	store.record("alice", &["bob@example.net"]).expect("record");
	assert_eq!(tag(dir.path(), "alice"), Some(format!("{id}\n")));
	assert!(store.knows("alice", "bob@example.net"));
	assert_eq!(store.new_in_last_day("alice").expect("count"), 1);
	assert_eq!(
		std::fs::read_dir(folder(dir.path(), "alice"))
			.expect("folder")
			.count(),
		1,
		"the tag is not inside the folder"
	);
	let mode = std::os::unix::fs::PermissionsExt::mode(
		&std::fs::metadata(tag_file(dir.path(), "alice"))
			.expect("tag")
			.permissions(),
	);
	assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn a_folder_without_a_tag_reads_as_before_and_is_not_attributed() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = CorrespondentStore::open(dir.path()).expect("store");
	store.record("alice", &["bob@example.net"]).expect("record");
	assert_eq!(tag(dir.path(), "alice"), None, "no identifier yet");
	assert!(store.knows("alice", "bob@example.net"));

	register(dir.path(), "alice", AccountId::new());
	assert!(store.knows("alice", "bob@example.net"));
	let again = store.record("alice", &["bob@example.net"]).expect("record");
	assert_eq!((again.new, again.known), (0, 1));
	// Nothing says whose the entries are, so they are neither taken nor set
	// aside: the folder stays as it was.
	assert_eq!(tag(dir.path(), "alice"), None);
	assert_eq!(archived(dir.path()), 0);
}

#[test]
fn an_empty_folder_without_a_tag_is_tagged() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = CorrespondentStore::open(dir.path()).expect("store");
	let id = AccountId::new();
	register(dir.path(), "alice", id);
	std::fs::create_dir_all(folder(dir.path(), "alice")).expect("folder");
	store.record("alice", &["bob@example.net"]).expect("record");
	assert_eq!(tag(dir.path(), "alice"), Some(format!("{id}\n")));
}

#[test]
fn a_reused_name_does_not_inherit_the_previous_owner() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = CorrespondentStore::open(dir.path()).expect("store");
	register(dir.path(), "alice", AccountId::new());
	store.record("alice", &["bob@example.net"]).expect("record");

	let successor = AccountId::new();
	register(dir.path(), "alice", successor);
	let outcome = store
		.enforce_new_recipient_cap("alice", &["bob@example.net"], Some(5))
		.expect("cap");
	assert_eq!(outcome, CapOutcome::Allowed { new: 1 });
	assert_eq!(archived(dir.path()), 2, "the folder and its tag are kept");
	assert_eq!(tag(dir.path(), "alice"), Some(format!("{successor}\n")));
	assert_eq!(store.new_in_last_day("alice").expect("count"), 1);
}

#[test]
fn removal_clears_its_own_folder_and_keeps_a_foreign_one() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = CorrespondentStore::open(dir.path()).expect("store");
	register(dir.path(), "alice", AccountId::new());
	store
		.record("alice", &["bob@example.net", "carol@example.net"])
		.expect("record");
	assert_eq!(store.remove_all_for("alice").expect("remove"), 2);
	assert!(!folder(dir.path(), "alice").exists());
	assert_eq!(
		tag(dir.path(), "alice"),
		None,
		"the tag goes with the folder"
	);
	assert_eq!(archived(dir.path()), 0);

	store.record("alice", &["bob@example.net"]).expect("record");
	register(dir.path(), "alice", AccountId::new());
	assert_eq!(store.remove_all_for("alice").expect("remove"), 0);
	assert!(!folder(dir.path(), "alice").exists());
	assert_eq!(tag(dir.path(), "alice"), None);
	assert_eq!(archived(dir.path()), 2, "the folder and its tag are kept");
}
