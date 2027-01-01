//! Which entries of a tree change owner. A test cannot give a file away, so
//! the change itself is replaced by a record of what it is asked for.

use std::collections::BTreeSet;
use std::os::unix::fs::{MetadataExt, symlink};

use super::*;

/// An owner nothing in the tree has, so that every entry differs from it.
const OTHER: u32 = u32::MAX - 1;

fn inode(path: &Path) -> u64 {
	fs::symlink_metadata(path).expect("metadata").ino()
}

fn handed(dir: &Path, name: &str) -> io::Result<BTreeSet<u64>> {
	let mut handed = BTreeSet::new();
	walk(
		&open_below(dir, 1)?,
		OsStr::new(name),
		OTHER,
		&mut |file| {
			handed.insert(file.metadata()?.ino());
			Ok(())
		},
		&mut 0,
	)?;
	Ok(handed)
}

#[test]
fn a_link_and_what_it_leads_to_keep_their_owner() {
	let dir = tempfile::tempdir().expect("tempdir");
	let root = dir.path();
	fs::create_dir_all(root.join("folder/new")).expect("folder");
	fs::write(root.join("folder/new/message"), "mail").expect("message");
	fs::create_dir(root.join("outside")).expect("outside");
	fs::write(root.join("outside/secret"), "secret").expect("secret");
	symlink(root.join("outside"), root.join("folder/to-dir")).expect("link");
	symlink(root.join("outside/secret"), root.join("folder/to-file")).expect("link");

	let handed = handed(root, "folder").expect("walk");

	let expected = ["folder", "folder/new", "folder/new/message"];
	assert_eq!(handed, expected.map(|path| inode(&root.join(path))).into());
}

#[test]
fn a_file_with_two_links_keeps_its_owner() {
	let dir = tempfile::tempdir().expect("tempdir");
	let root = dir.path();
	fs::create_dir(root.join("folder")).expect("folder");
	fs::write(root.join("elsewhere"), "secret").expect("file");
	fs::hard_link(root.join("elsewhere"), root.join("folder/second")).expect("link");

	let handed = handed(root, "folder").expect("walk");

	assert_eq!(handed, [inode(&root.join("folder"))].into());
}

#[test]
fn an_entry_that_is_gone_is_passed_over() {
	let dir = tempfile::tempdir().expect("tempdir");

	let handed = handed(dir.path(), "gone");

	assert!(handed.is_ok_and(|files| files.is_empty()));
}

#[test]
fn a_folder_replaced_after_it_was_looked_at_stops_the_walk() {
	let dir = tempfile::tempdir().expect("tempdir");
	let root = dir.path();
	fs::create_dir(root.join("folder")).expect("folder");
	fs::create_dir(root.join("other")).expect("other");
	let seen = fs::symlink_metadata(root.join("folder")).expect("metadata");
	fs::rename(root.join("folder"), root.join("kept")).expect("aside");
	fs::rename(root.join("other"), root.join("folder")).expect("swap");

	let opened = opened_dir(
		&open_below(root, 0).expect("open"),
		OsStr::new("folder"),
		&seen,
	);

	assert!(opened.is_err());
}

#[test]
fn a_folder_reached_through_a_link_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let root = dir.path();
	fs::create_dir_all(root.join("outside/folder")).expect("outside");
	symlink("outside", root.join("swapped")).expect("link");
	let like = fs::metadata(root).expect("metadata");

	let through = hand_over(&root.join("swapped"), 1, OsStr::new("folder"), &like);

	assert!(through.is_err(), "{through:?}");
}

#[test]
fn a_file_replaced_after_it_was_looked_at_stops_the_walk() {
	let dir = tempfile::tempdir().expect("tempdir");
	let root = dir.path();
	fs::write(root.join("message"), "mail").expect("file");
	fs::write(root.join("other"), "other").expect("file");
	let seen = fs::symlink_metadata(root.join("message")).expect("metadata");
	fs::rename(root.join("other"), root.join("message")).expect("swap");

	let opened = opened(
		&open_below(root, 0).expect("open"),
		OsStr::new("message"),
		&seen,
	);

	assert!(opened.is_err());
}
