use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::symlink;
use std::path::PathBuf;

use crate::util::fs_walk::rooted_write::{
	create_dir_all, create_if_absent, metadata, open_append, open_lock, open_read, remove_file,
	rename, write_atomic,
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

fn entries(dir: &std::path::Path) -> Vec<String> {
	let mut names: Vec<String> = std::fs::read_dir(dir)
		.expect("read_dir")
		.map(|entry| entry.expect("entry").file_name().to_string_lossy().into())
		.collect();
	names.sort();
	names
}

#[test]
fn write_atomic_creates_then_replaces_and_leaves_no_staging_file() {
	let l = layout();
	let file = l.root.join("state");
	write_atomic(&l.root, &file, b"one").expect("create");
	write_atomic(&l.root, &file, b"two").expect("replace");
	assert_eq!(std::fs::read(&file).expect("read"), b"two");
	assert_eq!(entries(&l.root), vec!["state"]);
}

#[test]
fn write_atomic_refuses_a_directory_that_is_a_link_out_of_the_root() {
	let l = layout();
	symlink(&l.outside, l.root.join("account")).expect("symlink");
	let target = l.root.join("account").join("state");
	assert_eq!(
		kind(write_atomic(&l.root, &target, b"x")),
		ErrorKind::InvalidInput
	);
	assert!(
		entries(&l.outside).is_empty(),
		"nothing was written outside"
	);
}

#[test]
fn write_atomic_refuses_a_dotdot_and_a_missing_directory() {
	let l = layout();
	let up = l.root.join("..").join("outside").join("state");
	assert_eq!(
		kind(write_atomic(&l.root, &up, b"x")),
		ErrorKind::InvalidInput
	);
	let missing = l.root.join("absent").join("state");
	assert_eq!(
		kind(write_atomic(&l.root, &missing, b"x")),
		ErrorKind::NotFound
	);
	assert!(entries(&l.outside).is_empty());
}

#[test]
fn write_atomic_replaces_a_link_at_the_leaf_without_following_it() {
	let l = layout();
	let victim = l.outside.join("victim");
	std::fs::write(&victim, "kept").expect("write");
	let file = l.root.join("state");
	symlink(&victim, &file).expect("symlink");
	write_atomic(&l.root, &file, b"new").expect("replace");
	assert_eq!(std::fs::read(&victim).expect("read"), b"kept");
	assert_eq!(std::fs::read(&file).expect("read"), b"new");
}

#[test]
fn write_atomic_cleans_its_staging_file_when_the_rename_fails() {
	let l = layout();
	let file = l.root.join("state");
	std::fs::create_dir(&file).expect("a directory at the destination");
	std::fs::write(file.join("inner"), "x").expect("write");
	assert!(write_atomic(&l.root, &file, b"x").is_err());
	assert_eq!(entries(&l.root), vec!["state"]);
}

#[test]
fn write_atomic_keeps_the_old_file_when_its_staged_content_cannot_be_synced() {
	let l = layout();
	let file = l.root.join("state");
	write_atomic(&l.root, &file, b"one").expect("create");
	crate::util::fs_walk::rooted_write::FAIL_SYNC.with(|refuse| refuse.set(true));
	let result = write_atomic(&l.root, &file, b"two");
	crate::util::fs_walk::rooted_write::FAIL_SYNC.with(|refuse| refuse.set(false));
	assert!(
		result.is_err(),
		"a write that was not synced is not reported"
	);
	assert_eq!(std::fs::read(&file).expect("read"), b"one");
	assert_eq!(entries(&l.root), vec!["state"]);
}

#[test]
fn create_if_absent_writes_once_owner_only_and_leaves_no_staging_file() {
	use std::os::unix::fs::PermissionsExt;
	let l = layout();
	let file = l.root.join("state");
	assert!(create_if_absent(&l.root, &file, b"first").expect("create"));
	assert!(!create_if_absent(&l.root, &file, b"second").expect("again"));
	assert_eq!(std::fs::read(&file).expect("read"), b"first");
	let mode = std::fs::metadata(&file)
		.expect("metadata")
		.permissions()
		.mode();
	assert_eq!(mode & 0o777, 0o600);
	assert_eq!(entries(&l.root), vec!["state"]);
}

#[test]
fn create_if_absent_does_not_follow_a_link_at_the_leaf() {
	let l = layout();
	let victim = l.outside.join("victim");
	std::fs::write(&victim, "kept").expect("write");
	let file = l.root.join("state");
	symlink(&victim, &file).expect("symlink");
	assert!(!create_if_absent(&l.root, &file, b"new").expect("taken"));
	assert_eq!(std::fs::read(&victim).expect("read"), b"kept");
	assert_eq!(entries(&l.root), vec!["state"]);
}

#[test]
fn create_if_absent_refuses_a_directory_that_is_a_link_out_of_the_root() {
	let l = layout();
	symlink(&l.outside, l.root.join("dir")).expect("symlink");
	let result = create_if_absent(&l.root, &l.root.join("dir").join("state"), b"x");
	assert_eq!(kind(result), ErrorKind::InvalidInput);
	assert!(entries(&l.outside).is_empty());
}

#[test]
fn open_lock_creates_without_truncating_and_refuses_a_link() {
	let l = layout();
	let lock = l.root.join(".lock");
	std::fs::write(&lock, "keep").expect("write");
	let mut file = open_lock(&l.root, &lock).expect("open");
	let mut text = String::new();
	std::fs::File::open(&lock)
		.expect("open")
		.read_to_string(&mut text)
		.expect("read");
	assert_eq!(text, "keep");
	file.write_all(b"").expect("write");
	assert!(open_lock(&l.root, &l.root.join(".new")).is_ok());

	let victim = l.outside.join("victim");
	std::fs::write(&victim, "kept").expect("write");
	symlink(&victim, l.root.join(".linked")).expect("symlink");
	assert_eq!(
		kind(open_lock(&l.root, &l.root.join(".linked"))),
		ErrorKind::InvalidInput
	);
	symlink(&l.outside, l.root.join("account")).expect("symlink");
	assert_eq!(
		kind(open_lock(&l.root, &l.root.join("account").join(".lock"))),
		ErrorKind::InvalidInput
	);
	assert_eq!(entries(&l.outside), vec!["victim"]);
}

#[test]
fn open_append_adds_to_the_end_and_open_read_reads_it_back() {
	let l = layout();
	let log = l.root.join("log");
	open_append(&l.root, &log)
		.expect("open")
		.write_all(b"a\n")
		.expect("write");
	open_append(&l.root, &log)
		.expect("open")
		.write_all(b"b\n")
		.expect("write");
	let mut text = String::new();
	open_read(&l.root, &log)
		.expect("open")
		.read_to_string(&mut text)
		.expect("read");
	assert_eq!(text, "a\nb\n");
	assert_eq!(
		kind(open_read(&l.root, &l.root.join("none"))),
		ErrorKind::NotFound
	);
}

#[test]
fn open_read_and_append_refuse_a_link_and_a_directory_out_of_the_root() {
	let l = layout();
	std::fs::write(l.outside.join("note"), "reached").expect("write");
	symlink(l.outside.join("note"), l.root.join("note")).expect("symlink");
	assert_eq!(
		kind(open_read(&l.root, &l.root.join("note"))),
		ErrorKind::InvalidInput
	);
	assert_eq!(
		kind(open_append(&l.root, &l.root.join("note"))),
		ErrorKind::InvalidInput
	);
	symlink(&l.outside, l.root.join("account")).expect("symlink");
	let through = l.root.join("account").join("note");
	assert_eq!(kind(open_read(&l.root, &through)), ErrorKind::InvalidInput);
	assert_eq!(
		kind(open_append(&l.root, &through)),
		ErrorKind::InvalidInput
	);
	assert_eq!(
		std::fs::read(l.outside.join("note")).expect("read"),
		b"reached"
	);
}

#[test]
fn open_read_append_and_lock_refuse_a_link_and_a_directory_at_the_last_name() {
	let l = layout();
	let victim = l.outside.join("victim");
	std::fs::write(&victim, "kept").expect("write");
	symlink(&victim, l.root.join("linked")).expect("symlink");
	std::fs::create_dir(l.root.join("dir")).expect("mkdir");
	for name in ["linked", "dir"] {
		let path = l.root.join(name);
		assert_eq!(
			kind(open_read(&l.root, &path)),
			ErrorKind::InvalidInput,
			"{name}"
		);
		assert_eq!(
			kind(open_append(&l.root, &path)),
			ErrorKind::InvalidInput,
			"{name}"
		);
		assert_eq!(
			kind(open_lock(&l.root, &path)),
			ErrorKind::InvalidInput,
			"{name}"
		);
	}
	assert_eq!(std::fs::read_to_string(&victim).expect("read"), "kept");
}

#[test]
fn rename_checks_both_operands() {
	let l = layout();
	std::fs::write(l.root.join("from"), "x").expect("write");
	std::fs::create_dir(l.root.join("sub")).expect("mkdir");
	rename(
		&l.root,
		&l.root.join("from"),
		&l.root.join("sub").join("to"),
	)
	.expect("move");
	assert!(l.root.join("sub").join("to").exists());

	std::fs::write(l.root.join("again"), "x").expect("write");
	symlink(&l.outside, l.root.join("account")).expect("symlink");
	let out = l.root.join("account").join("to");
	assert_eq!(
		kind(rename(&l.root, &l.root.join("again"), &out)),
		ErrorKind::InvalidInput
	);
	std::fs::write(l.outside.join("secret"), "x").expect("write");
	let from_out = l.root.join("account").join("secret");
	assert_eq!(
		kind(rename(&l.root, &from_out, &l.root.join("taken"))),
		ErrorKind::InvalidInput
	);
	assert!(l.root.join("again").exists());
	assert!(l.outside.join("secret").exists());
	assert_eq!(entries(&l.outside), vec!["secret"]);
}

#[test]
fn metadata_reads_inside_the_root_and_refuses_a_directory_out_of_it() {
	let l = layout();
	std::fs::write(l.root.join("here"), "x").expect("write");
	assert_eq!(
		metadata(&l.root, &l.root.join("here")).expect("meta").len(),
		1
	);
	assert_eq!(
		kind(metadata(&l.root, &l.root.join("none"))),
		ErrorKind::NotFound
	);

	std::fs::write(l.outside.join("note"), "reached").expect("write");
	symlink(&l.outside, l.root.join("account")).expect("symlink");
	let through = l.root.join("account").join("note");
	assert_eq!(kind(metadata(&l.root, &through)), ErrorKind::InvalidInput);
}

#[test]
fn remove_file_removes_inside_the_root_and_refuses_a_directory_out_of_it() {
	let l = layout();
	std::fs::write(l.root.join("here"), "x").expect("write");
	remove_file(&l.root, &l.root.join("here")).expect("remove");
	assert!(!l.root.join("here").exists());

	std::fs::write(l.outside.join("note"), "reached").expect("write");
	symlink(&l.outside, l.root.join("account")).expect("symlink");
	let through = l.root.join("account").join("note");
	assert_eq!(
		kind(remove_file(&l.root, &through)),
		ErrorKind::InvalidInput
	);
	assert!(l.outside.join("note").exists());
}

#[test]
fn create_dir_all_makes_the_tail_and_refuses_a_link_out_of_the_root() {
	let l = layout();
	let deep = l.root.join("a").join("b").join("c");
	create_dir_all(&l.root, &deep).expect("create");
	create_dir_all(&l.root, &deep).expect("again");
	assert!(deep.is_dir());

	symlink(&l.outside, l.root.join("account")).expect("symlink");
	let through = l.root.join("account").join("archive");
	assert_eq!(
		kind(create_dir_all(&l.root, &through)),
		ErrorKind::InvalidInput
	);
	assert!(entries(&l.outside).is_empty());
	let up = l.root.join("..").join("outside").join("made");
	assert_eq!(kind(create_dir_all(&l.root, &up)), ErrorKind::InvalidInput);
	assert!(entries(&l.outside).is_empty());
}
