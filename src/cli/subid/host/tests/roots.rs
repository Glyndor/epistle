//! Tests for which trees the move shifts: a tree is shifted only when it is a
//! directory the account owns, reached without links, under directories that
//! only root and the account can change.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use super::super::super::mover::Host;
use super::super::super::shift::{IdShift, Shift};
use super::super::super::table::Block;
use super::super::System;
use crate::cli::rootless::identity::Identity;

/// The account's uid, as this process sees it.
fn me() -> u32 {
	// SAFETY: getuid takes no arguments and cannot fail.
	unsafe { libc::getuid() }
}

/// A system whose account is `uid` and whose trees are `roots`.
fn system(uid: u32, roots: Vec<PathBuf>) -> System {
	System {
		uid,
		home: PathBuf::from("/nonexistent-home"),
		identity: Identity::new(uid, uid, vec![uid]),
		roots,
		journal_dir: PathBuf::from("/nonexistent-journal"),
	}
}

/// A block that no file in a test tree holds.
fn block() -> Block {
	Block {
		start: 3_000_000_000,
		count: 1,
	}
}

/// A block the account holds, which is the test user's own id: a tree the
/// test user owns carries an id of it.
fn held_by_test_user() -> [Block; 1] {
	[Block {
		start: u64::from(me()),
		count: 1,
	}]
}

/// A shift of that block, which no entry of the trees carries.
fn shift() -> Shift {
	Shift {
		uid: Some(IdShift {
			from: 3_000_000_000,
			to: 3_000_100_000,
			count: 1,
		}),
		gid: None,
	}
}

/// A directory `tree` under a fresh directory, owned by the test user.
fn tree() -> (tempfile::TempDir, PathBuf) {
	let dir = tempfile::tempdir().unwrap();
	let tree = dir.path().join("tree");
	std::fs::create_dir(&tree).unwrap();
	// Private whatever the umask of the run: a group-writable directory above
	// a tree is refused.
	std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
	(dir, tree)
}

/// Refuse `root` both before the move (`owned`) and while shifting.
fn refused(root: PathBuf, uid: u32) {
	let mut host = system(uid, vec![root.clone()]);
	assert!(
		host.owned(Some(block()), None, &[]).is_err(),
		"{}: owned must refuse it",
		root.display()
	);
	assert!(
		host.shift(shift(), &[]).is_err(),
		"{}: shift must refuse it",
		root.display()
	);
}

#[test]
fn a_system_directory_is_refused_by_name() {
	let mut host = system(me(), vec![PathBuf::from("/etc")]);
	let error = host
		.owned(Some(block()), None, &[])
		.expect_err("/etc is never a tree of the move");
	assert!(error.contains("system directory"), "{error}");
	let error = host
		.shift(shift(), &[])
		.expect_err("/etc is never a tree of the move");
	assert!(error.contains("system directory"), "{error}");
}

#[test]
fn a_tree_owned_by_someone_else_is_refused() {
	let (_dir, tree) = tree();
	let mut host = system(me().wrapping_add(1), vec![tree]);
	let error = host
		.owned(Some(block()), None, &[])
		.expect_err("the owner is neither the account nor an id it holds");
	assert!(error.contains("neither"), "{error}");
	let error = host
		.shift(shift(), &[])
		.expect_err("the owner is neither the account nor an id it holds");
	assert!(error.contains("neither"), "{error}");
}

#[test]
fn a_tree_owned_by_a_held_id_passes_the_owner_rule_of_owned() {
	let (_dir, tree) = tree();
	if me() == 0 {
		println!("skipped: as root the held id is 0, the tree's own owner");
		return;
	}
	let kept = held_by_test_user();
	let mut host = system(me().wrapping_add(1), vec![tree]);
	for (uid, gid) in [(Some(block()), None), (None, Some(block()))] {
		// The tree's own owner passes; the test directory above it, which the
		// test user owns, is refused by the ancestor check that follows.
		let error = host
			.owned(uid, gid, &kept)
			.expect_err("the directory above the tree is refused");
		assert!(
			error.contains("can be changed by someone other than root"),
			"{error}"
		);
	}
}

#[test]
fn a_tree_owned_by_a_held_id_passes_the_owner_rule_of_shift() {
	let (_dir, tree) = tree();
	if me() == 0 {
		println!("skipped: as root the held id is 0, the tree's own owner");
		return;
	}
	let kept = held_by_test_user();
	let mut host = system(me().wrapping_add(1), vec![tree]);
	let error = host
		.shift(shift(), &kept)
		.expect_err("the directory above the tree is refused");
	assert!(
		error.contains("can be changed by someone other than root"),
		"{error}"
	);
}

#[test]
fn a_link_is_refused_as_a_root_even_when_it_points_at_a_tree() {
	let (dir, tree) = tree();
	let link = dir.path().join("link");
	std::os::unix::fs::symlink(&tree, &link).unwrap();
	refused(link, me());
}

#[test]
fn a_tree_reached_through_a_linked_directory_is_refused() {
	let (dir, _tree) = tree();
	let alias = dir.path().join("alias");
	std::os::unix::fs::symlink(dir.path(), &alias).unwrap();
	refused(alias.join("tree"), me());
}

#[test]
fn a_tree_below_a_directory_others_can_write_is_refused() {
	let (dir, tree) = tree();
	std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
	refused(tree, me());
}

#[test]
fn a_tree_of_the_account_below_private_directories_is_shifted() {
	let (_dir, tree) = tree();
	let mut host = system(me(), vec![tree.clone()]);
	host.owned(Some(block()), None, &[])
		.unwrap_or_else(|error| panic!("{}: {error}", tree.display()));
	let tally = host
		.shift(shift(), &[])
		.unwrap_or_else(|error| panic!("{}: {error}", tree.display()));
	assert_eq!(tally.changed, 0, "no entry holds the block");
	assert_eq!(tally.scanned, 1, "the tree itself is walked");
}
