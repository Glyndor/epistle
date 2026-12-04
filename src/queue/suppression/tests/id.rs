//! The `<digest>.account-id` tag beside an account's suppression folder.

use std::path::Path;

use super::*;
use crate::directory_store::AccountId;

/// Write the registry the stores read the identifier from. It goes through a
/// staging file and a rename, as the server writes it, so that the reader
/// sees a new file whatever the clock resolution is.
pub(in crate::queue::suppression) fn register(data_dir: &Path, name: &str, id: AccountId) {
	let text = format!(
		"[[account]]\nid = \"{id}\"\nname = \"{name}\"\nsource = \"dynamic\"\ncreated_at = \"2026-12-02T10:00:00Z\"\n"
	);
	let staged = data_dir.join(format!(".account-ids.{}.tmp", uuid::Uuid::now_v7()));
	std::fs::write(&staged, text).expect("staged registry");
	std::fs::rename(staged, data_dir.join("account-ids.toml")).expect("registry");
}

pub(in crate::queue::suppression) fn tag(list: &SuppressionList, account: &str) -> Option<String> {
	let mut name = list.account_dir(account).into_os_string();
	name.push(".account-id");
	std::fs::read_to_string(name).ok()
}

pub(in crate::queue::suppression) fn archived(data_dir: &Path) -> usize {
	std::fs::read_dir(data_dir.join("suppression").join("orphans"))
		.map_or(0, |entries| entries.flatten().count())
}

#[test]
fn the_identifier_is_written_next_to_the_name() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = AccountId::new();
	register(dir.path(), "alice", id);
	let list = SuppressionList::open(dir.path()).expect("open");
	list.suppress_for("alice", "bob@example.net");
	assert_eq!(tag(&list, "alice"), Some(format!("{id}\n")));
	assert!(list.is_suppressed_for("alice", "bob@example.net"));
	// The tag is beside the folder, not an entry of it.
	assert_eq!(
		std::fs::read_dir(list.account_dir("alice"))
			.expect("folder")
			.count(),
		1
	);
	assert_eq!(list.list_for("alice"), vec!["bob@example.net".to_string()]);
	assert_eq!(list.entries_for("alice").len(), 1);
}

#[test]
fn a_folder_without_a_tag_reads_as_before_and_is_not_attributed() {
	let dir = tempfile::tempdir().expect("tempdir");
	let list = SuppressionList::open(dir.path()).expect("open");
	list.suppress_for("alice", "bob@example.net");
	assert_eq!(tag(&list, "alice"), None, "no identifier yet");
	assert!(list.is_suppressed_for("alice", "bob@example.net"));

	register(dir.path(), "alice", AccountId::new());
	assert!(list.is_suppressed_for("alice", "bob@example.net"));
	list.suppress_for("alice", "carol@example.net");
	// Nothing says whose the entries are, so they are neither taken nor set
	// aside: the folder stays as it was.
	assert_eq!(tag(&list, "alice"), None);
	assert_eq!(list.list_for("alice").len(), 2);
	assert_eq!(archived(dir.path()), 0);
}

#[test]
fn an_empty_folder_without_a_tag_is_tagged() {
	let dir = tempfile::tempdir().expect("tempdir");
	let list = SuppressionList::open(dir.path()).expect("open");
	let id = AccountId::new();
	register(dir.path(), "alice", id);
	std::fs::create_dir_all(list.account_dir("alice")).expect("folder");
	list.suppress_for("alice", "bob@example.net");
	assert_eq!(tag(&list, "alice"), Some(format!("{id}\n")));
}

#[test]
fn a_reused_name_does_not_inherit_the_previous_owner() {
	let dir = tempfile::tempdir().expect("tempdir");
	let list = SuppressionList::open(dir.path()).expect("open");
	register(dir.path(), "alice", AccountId::new());
	list.suppress_for("alice", "bob@example.net");

	let successor = AccountId::new();
	register(dir.path(), "alice", successor);
	list.try_suppress_for_because("alice", "carol@example.net", "550 no such user", 1)
		.expect("suppress");
	assert!(!list.is_suppressed_for("alice", "bob@example.net"));
	assert!(list.is_suppressed_for("alice", "carol@example.net"));
	assert_eq!(archived(dir.path()), 2, "the folder and its tag are kept");
	assert_eq!(tag(&list, "alice"), Some(format!("{successor}\n")));
}

#[test]
fn removal_clears_its_own_folder_and_keeps_a_foreign_one() {
	let dir = tempfile::tempdir().expect("tempdir");
	let list = SuppressionList::open(dir.path()).expect("open");
	register(dir.path(), "alice", AccountId::new());
	list.suppress_for("alice", "bob@example.net");
	list.suppress_for("alice", "carol@example.net");
	assert_eq!(list.remove_all_for("alice").expect("remove"), 2);
	assert!(!list.account_dir("alice").exists());
	assert_eq!(tag(&list, "alice"), None, "the tag goes with the folder");
	assert_eq!(archived(dir.path()), 0);

	list.suppress_for("alice", "bob@example.net");
	register(dir.path(), "alice", AccountId::new());
	assert_eq!(list.remove_all_for("alice").expect("remove"), 0);
	assert!(!list.account_dir("alice").exists());
	assert_eq!(tag(&list, "alice"), None);
	assert_eq!(archived(dir.path()), 2, "the folder and its tag are kept");
}
