//! A link put in the place of a directory or a file between the check and the
//! call is refused, or it changes nothing outside the root. Each test installs
//! the swap with the seam of [`crate::util::fs_walk::rooted`], so it runs at one
//! known step of the walk and not in a race.

use std::io::{ErrorKind, Read};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use crate::util::fs_walk::rooted::hook;
use crate::util::fs_walk::rooted_write::{
	create_dir, create_dir_all, create_if_absent, metadata, open_append, open_lock, open_read,
	remove_file, rename, write_atomic, write_secret,
};

/// A `root` directory with a sibling `outside` one the writes must never reach.
struct Layout {
	_guard: tempfile::TempDir,
	root: PathBuf,
	outside: PathBuf,
}

fn layout() -> Layout {
	let guard = tempfile::tempdir().expect("tempdir");
	let root = guard.path().join("root");
	let outside = guard.path().join("outside");
	std::fs::create_dir(&root).expect("mkdir root");
	std::fs::create_dir(&outside).expect("mkdir outside");
	Layout {
		_guard: guard,
		root,
		outside,
	}
}

fn kind<T>(result: std::io::Result<T>) -> ErrorKind {
	match result {
		Ok(_) => panic!("the call must refuse this"),
		Err(error) => error.kind(),
	}
}

fn entries(dir: &Path) -> Vec<String> {
	let mut names: Vec<String> = std::fs::read_dir(dir)
		.expect("read_dir")
		.map(|entry| entry.expect("entry").file_name().to_string_lossy().into())
		.collect();
	names.sort();
	names
}

/// Install a swap that turns `root/account` into a link to `outside`, to run
/// the first time the walk looks at `account`.
fn swap_account_for_link(root: &Path, outside: &Path) {
	let (root, outside) = (root.to_path_buf(), outside.to_path_buf());
	hook::set(move || {
		let account = root.join("account");
		std::fs::rename(&account, root.join("account-moved")).expect("rename");
		symlink(&outside, &account).expect("symlink");
	});
}

#[test]
fn open_read_refuses_a_file_swapped_for_a_link_before_it_is_opened() {
	let l = layout();
	let victim = l.outside.join("victim");
	std::fs::write(&victim, "kept").expect("write");
	let file = l.root.join("state");
	std::fs::write(&file, "inside").expect("write");
	let (swapped, target) = (file.clone(), victim.clone());
	hook::set(move || {
		std::fs::remove_file(&swapped).expect("unlink");
		symlink(&target, &swapped).expect("symlink");
	});
	assert_eq!(kind(open_read(&l.root, &file)), ErrorKind::InvalidInput);
	assert_eq!(std::fs::read(&victim).expect("read"), b"kept");
}

#[test]
fn open_append_and_open_lock_refuse_a_file_swapped_for_a_link_before_the_open() {
	let l = layout();
	let victim = l.outside.join("victim");
	std::fs::write(&victim, "kept").expect("write");
	for name in ["log", ".lock"] {
		let file = l.root.join(name);
		std::fs::write(&file, "inside").expect("write");
		let (swapped, target) = (file.clone(), victim.clone());
		hook::set(move || {
			std::fs::remove_file(&swapped).expect("unlink");
			symlink(&target, &swapped).expect("symlink");
		});
		let result = if name == "log" {
			kind(open_append(&l.root, &file))
		} else {
			kind(open_lock(&l.root, &file))
		};
		assert_eq!(result, ErrorKind::InvalidInput, "{name}");
	}
	let mut text = String::new();
	std::fs::File::open(&victim)
		.expect("open")
		.read_to_string(&mut text)
		.expect("read");
	assert_eq!(text, "kept");
}

#[test]
fn write_atomic_refuses_a_directory_swapped_for_a_link_before_the_walk_looks_at_it() {
	let l = layout();
	std::fs::create_dir(l.root.join("account")).expect("mkdir");
	swap_account_for_link(&l.root, &l.outside);
	let target = l.root.join("account").join("state");
	assert_eq!(
		kind(write_atomic(&l.root, &target, b"x")),
		ErrorKind::InvalidInput
	);
	assert!(entries(&l.outside).is_empty(), "nothing written outside");
}

#[test]
fn create_if_absent_and_write_secret_refuse_a_swapped_directory() {
	let l = layout();
	std::fs::create_dir(l.root.join("account")).expect("mkdir");
	let target = l.root.join("account").join("state");
	swap_account_for_link(&l.root, &l.outside);
	assert_eq!(
		kind(create_if_absent(&l.root, &target, b"x")),
		ErrorKind::InvalidInput
	);
	assert!(entries(&l.outside).is_empty(), "nothing written outside");
	std::fs::remove_file(l.root.join("account")).expect("unlink the link");
	std::fs::rename(l.root.join("account-moved"), l.root.join("account")).expect("restore");

	swap_account_for_link(&l.root, &l.outside);
	assert_eq!(
		kind(write_secret(&l.root, &target, b"x")),
		ErrorKind::InvalidInput
	);
	assert!(entries(&l.outside).is_empty(), "nothing written outside");
}

#[test]
fn rename_refuses_a_source_directory_swapped_for_a_link() {
	let l = layout();
	std::fs::create_dir(l.root.join("account")).expect("mkdir");
	std::fs::write(l.root.join("account").join("from"), "x").expect("write");
	swap_account_for_link(&l.root, &l.outside);
	let (from, to) = (l.root.join("account").join("from"), l.root.join("to"));
	assert_eq!(kind(rename(&l.root, &from, &to)), ErrorKind::InvalidInput);
	assert!(!l.root.join("to").exists(), "nothing moved");
	assert!(entries(&l.outside).is_empty(), "nothing moved outside");
}

#[test]
fn remove_file_and_metadata_refuse_a_swapped_directory_and_leave_the_target() {
	let l = layout();
	std::fs::create_dir(l.root.join("account")).expect("mkdir");
	std::fs::write(l.root.join("account").join("file"), "x").expect("write");
	std::fs::write(l.outside.join("file"), "kept").expect("write");
	swap_account_for_link(&l.root, &l.outside);
	let file = l.root.join("account").join("file");
	assert_eq!(kind(remove_file(&l.root, &file)), ErrorKind::InvalidInput);
	assert_eq!(
		std::fs::read(l.outside.join("file")).expect("read"),
		b"kept"
	);

	std::fs::remove_file(l.root.join("account")).expect("unlink the link");
	std::fs::rename(l.root.join("account-moved"), l.root.join("account")).expect("restore");
	swap_account_for_link(&l.root, &l.outside);
	assert_eq!(kind(metadata(&l.root, &file)), ErrorKind::InvalidInput);
	assert_eq!(
		std::fs::read(l.outside.join("file")).expect("read"),
		b"kept"
	);
}

#[test]
fn create_dir_refuses_a_swapped_directory_and_creates_nothing_outside() {
	let l = layout();
	std::fs::create_dir(l.root.join("account")).expect("mkdir");
	swap_account_for_link(&l.root, &l.outside);
	let target = l.root.join("account").join("new");
	assert_eq!(kind(create_dir(&l.root, &target)), ErrorKind::InvalidInput);
	assert!(entries(&l.outside).is_empty(), "nothing created outside");
}

#[test]
fn create_dir_all_refuses_a_directory_swapped_for_a_link_on_its_first_step() {
	let l = layout();
	std::fs::create_dir(l.root.join("account")).expect("mkdir");
	swap_account_for_link(&l.root, &l.outside);
	let target = l.root.join("account").join("x").join("y");
	assert_eq!(
		kind(create_dir_all(&l.root, &target)),
		ErrorKind::InvalidInput
	);
	assert!(entries(&l.outside).is_empty(), "nothing created outside");
}

#[test]
fn create_dir_all_refuses_a_link_planted_at_a_name_the_walk_has_not_reached() {
	let l = layout();
	std::fs::create_dir(l.root.join("a")).expect("mkdir");
	let (root, outside) = (l.root.clone(), l.outside.clone());
	hook::set(move || {
		let (root, outside) = (root.clone(), outside.clone());
		hook::set(move || {
			symlink(&outside, root.join("a").join("b")).expect("symlink");
		});
	});
	let target = l.root.join("a").join("b").join("c");
	assert_eq!(
		kind(create_dir_all(&l.root, &target)),
		ErrorKind::InvalidInput
	);
	assert!(entries(&l.outside).is_empty(), "nothing created outside");
}

#[test]
fn write_secret_replaces_a_leaf_swapped_for_a_link_before_its_rename() {
	let l = layout();
	let account = l.root.join("account");
	std::fs::create_dir(&account).expect("mkdir");
	std::fs::write(account.join("state"), "inside").expect("write");
	let victim = l.outside.join("victim");
	std::fs::write(&victim, "kept").expect("write");
	let (leaf, target) = (account.join("state"), victim.clone());
	// The first action runs while the walk opens `account`, and installs the
	// second, which runs after the staging file is written and before it is
	// renamed onto the final name.
	hook::set(move || {
		let (leaf, target) = (leaf.clone(), target.clone());
		hook::set(move || {
			std::fs::remove_file(&leaf).expect("unlink");
			symlink(&target, &leaf).expect("symlink");
		});
	});
	write_secret(&l.root, &account.join("state"), b"x").expect("write_secret");
	assert_eq!(std::fs::read(&victim).expect("read"), b"kept");
	let found = std::fs::symlink_metadata(account.join("state")).expect("stat");
	assert!(!found.file_type().is_symlink(), "the link was replaced");
	assert_eq!(std::fs::read(account.join("state")).expect("read"), b"x");
}

#[test]
fn a_component_swapped_after_its_parent_was_opened_is_refused_by_a_write() {
	let l = layout();
	std::fs::create_dir_all(l.root.join("account").join("sub")).expect("mkdir");
	let (root, outside) = (l.root.clone(), l.outside.clone());
	hook::set(move || {
		let (root, outside) = (root.clone(), outside.clone());
		hook::set(move || {
			let sub = root.join("account").join("sub");
			std::fs::rename(&sub, root.join("account").join("sub-moved")).expect("rename");
			symlink(&outside, &sub).expect("symlink");
		});
	});
	let target = l.root.join("account").join("sub").join("state");
	assert_eq!(
		kind(write_atomic(&l.root, &target, b"x")),
		ErrorKind::InvalidInput
	);
	assert!(entries(&l.outside).is_empty(), "nothing written outside");
}
