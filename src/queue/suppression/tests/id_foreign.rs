//! A folder a previous owner of the name left, a tag nobody can read, two
//! writers at once, and a link out of the data directory.

use std::path::{Path, PathBuf};
use std::sync::Barrier;

use super::id::{archived, register, tag};
use super::*;
use crate::directory_store::AccountId;

/// A list over `dir` with a folder of "alice" tagged with the first
/// identifier and the registry now giving the name to the second.
fn left_behind(dir: &Path) -> (SuppressionList, AccountId, AccountId) {
	let list = SuppressionList::open(dir).expect("open");
	let previous = AccountId::new();
	register(dir, "alice", previous);
	list.suppress_for("alice", "old@example.net");
	let successor = AccountId::new();
	register(dir, "alice", successor);
	(list, previous, successor)
}

fn tag_path(list: &SuppressionList, account: &str) -> PathBuf {
	let mut name = list.account_dir(account).into_os_string();
	name.push(".account-id");
	PathBuf::from(name)
}

#[test]
fn a_folder_of_a_previous_owner_is_read_as_empty_and_not_moved() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (list, previous, _) = left_behind(dir.path());
	assert!(!list.is_suppressed_for("alice", "old@example.net"));
	assert!(list.entry_for("alice", "old@example.net").is_none());
	assert!(list.entries_for("alice").is_empty());
	assert!(list.list_for("alice").is_empty());
	assert!(list.account_dir("alice").is_dir());
	assert_eq!(tag(&list, "alice"), Some(format!("{previous}\n")));
	assert_eq!(archived(dir.path()), 0, "a read moves nothing");

	// There is nothing of the account's to remove from it.
	list.remove_for("alice", "old@example.net").expect("remove");
	assert_eq!(
		std::fs::read_dir(list.account_dir("alice"))
			.expect("folder")
			.count(),
		1
	);
}

#[test]
fn removing_the_account_with_a_tag_that_cannot_be_read_moves_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (list, _, _) = left_behind(dir.path());
	std::fs::write(tag_path(&list, "alice"), "not-an-id\n").expect("tag");
	assert!(list.remove_all_for("alice").is_err());
	assert_eq!(
		std::fs::read_to_string(tag_path(&list, "alice")).expect("tag"),
		"not-an-id\n"
	);
	assert_eq!(
		std::fs::read_dir(list.account_dir("alice"))
			.expect("folder")
			.count(),
		1
	);
	assert_eq!(archived(dir.path()), 0);
}

#[test]
fn two_writers_over_a_foreign_folder_keep_both_entries_and_set_one_generation_aside() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (_, _, successor) = left_behind(dir.path());
	let barrier = Barrier::new(2);
	std::thread::scope(|scope| {
		for address in ["x@example.net", "y@example.net"] {
			let (barrier, path) = (&barrier, dir.path());
			scope.spawn(move || {
				let list = SuppressionList::open(path).expect("open");
				barrier.wait();
				list.suppress_for("alice", address);
			});
		}
	});
	let list = SuppressionList::open(dir.path()).expect("open");
	assert!(list.is_suppressed_for("alice", "x@example.net"));
	assert!(list.is_suppressed_for("alice", "y@example.net"));
	assert!(!list.is_suppressed_for("alice", "old@example.net"));
	assert_eq!(archived(dir.path()), 2, "one folder and its tag, once");
	assert_eq!(tag(&list, "alice"), Some(format!("{successor}\n")));
}

#[test]
fn a_tag_that_cannot_be_read_stops_the_write_and_is_left_alone() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (list, _, _) = left_behind(dir.path());
	std::fs::write(tag_path(&list, "alice"), "not-an-id\n").expect("tag");
	list.suppress_for("alice", "new@example.net");
	list.suppress_for_because("alice", "newer@example.net", "550", 1);
	assert!(
		list.try_suppress_for_because("alice", "newest@example.net", "550", 1)
			.is_err()
	);
	assert_eq!(
		std::fs::read_to_string(tag_path(&list, "alice")).expect("tag"),
		"not-an-id\n"
	);
	assert_eq!(
		std::fs::read_dir(list.account_dir("alice"))
			.expect("folder")
			.count(),
		1,
		"only the entry that was there"
	);
	assert_eq!(archived(dir.path()), 0);
}

#[test]
fn a_registry_that_cannot_be_read_stops_the_write() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (list, previous, _) = left_behind(dir.path());
	std::fs::write(dir.path().join("account-ids.toml"), "[[account\n").expect("registry");
	list.suppress_for("alice", "new@example.net");
	assert!(
		list.try_suppress_for_because_once("alice", "newer@example.net", "550", 1)
			.is_err()
	);
	assert!(list.remove_all_for("alice").is_err());
	assert!(list.entries_for("alice").is_empty());
	assert_eq!(
		std::fs::read_dir(list.account_dir("alice"))
			.expect("folder")
			.count(),
		1
	);
	assert_eq!(tag(&list, "alice"), Some(format!("{previous}\n")));
}

#[test]
fn an_orphans_link_that_leaves_the_data_directory_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let outside = tempfile::tempdir().expect("outside");
	let (list, previous, _) = left_behind(dir.path());
	std::os::unix::fs::symlink(outside.path(), dir.path().join("suppression/orphans"))
		.expect("link");
	assert!(
		list.try_suppress_for_because("alice", "new@example.net", "550", 1)
			.is_err()
	);
	assert!(list.remove_all_for("alice").is_err());
	assert_eq!(
		std::fs::read_dir(outside.path()).expect("outside").count(),
		0,
		"nothing was moved out of the data directory"
	);
	assert!(list.account_dir("alice").is_dir());
	assert_eq!(tag(&list, "alice"), Some(format!("{previous}\n")));
}
