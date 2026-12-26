//! Links, FIFOs and regular files at the names the confined reads and writes
//! act on: an open or a metadata read does not follow a link, a FIFO is refused
//! at once, a rename replaces a link instead of writing through it, and a
//! regular file is refused where a directory is needed.

use std::io::ErrorKind;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

use crate::util::fs_walk::rooted::{hook, read};
use crate::util::fs_walk::rooted_write::{
	create_dir_all, metadata, open_append, open_lock, open_read, rename,
};

/// A `root` directory with a sibling `outside` one the calls must never reach.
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

fn mkfifo(path: &Path) {
	let name = std::ffi::CString::new(path.to_str().expect("utf8")).expect("cstring");
	// SAFETY: `name` is a valid NUL-terminated path.
	assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
}

#[test]
fn open_read_refuses_a_fifo_at_the_final_name_at_once() {
	let l = layout();
	let fifo = l.root.join("pipe");
	mkfifo(&fifo);
	let (root, path) = (l.root.clone(), fifo.clone());
	let (sender, receiver) = mpsc::channel();
	let worker = std::thread::spawn(move || {
		let _ = sender.send(open_read(&root, &path).map(|_| ()));
	});
	let result = receiver
		.recv_timeout(Duration::from_secs(2))
		.expect("open_read returned within two seconds");
	worker.join().expect("join");
	let error = result.expect_err("a FIFO is not a regular file");
	assert_eq!(error.kind(), ErrorKind::InvalidInput);
	assert!(error.to_string().contains("not a regular file"), "{error}");
}

#[test]
fn metadata_refuses_a_link_inside_the_root_even_when_its_target_is_inside_too() {
	let l = layout();
	std::fs::write(l.root.join("here"), "x").expect("write");
	symlink(l.root.join("here"), l.root.join("alias")).expect("symlink");
	assert_eq!(
		metadata(&l.root, &l.root.join("here"))
			.expect("the target itself")
			.len(),
		1
	);
	assert_eq!(
		kind(metadata(&l.root, &l.root.join("alias"))),
		ErrorKind::InvalidInput
	);
}

#[test]
fn create_dir_all_refuses_a_regular_file_as_its_last_component_and_keeps_its_bytes() {
	let l = layout();
	let file = l.root.join("state");
	std::fs::write(&file, "kept").expect("write");
	assert_eq!(
		kind(create_dir_all(&l.root, &file)),
		ErrorKind::NotADirectory
	);
	assert_eq!(std::fs::read(&file).expect("read"), b"kept");
}

#[test]
fn rename_replaces_a_link_at_the_destination_and_leaves_the_file_it_pointed_to() {
	let l = layout();
	let victim = l.outside.join("victim");
	std::fs::write(&victim, "kept").expect("write");
	std::fs::write(l.root.join("new"), "moved").expect("write");
	let to = l.root.join("name");
	symlink(&victim, &to).expect("symlink");
	rename(&l.root, &l.root.join("new"), &to).expect("rename");
	assert!(
		std::fs::symlink_metadata(&to)
			.expect("stat")
			.file_type()
			.is_file(),
		"the link at the destination was replaced by the file"
	);
	assert_eq!(std::fs::read(&to).expect("read"), b"moved");
	assert_eq!(std::fs::read(&victim).expect("read"), b"kept");
}

#[test]
fn read_refuses_a_leaf_swapped_for_an_outside_link_after_its_directory_is_open() {
	let l = layout();
	let account = l.root.join("account");
	std::fs::create_dir(&account).expect("mkdir");
	std::fs::write(account.join("state"), "inside").expect("write");
	let victim = l.outside.join("victim");
	std::fs::write(&victim, "kept").expect("write");
	let (leaf, target) = (account.join("state"), victim.clone());
	hook::set(move || {
		std::fs::remove_file(&leaf).expect("unlink");
		symlink(&target, &leaf).expect("symlink");
	});
	assert_eq!(
		kind(read(&l.root, account.join("state"))),
		ErrorKind::InvalidInput
	);
	assert_eq!(std::fs::read(&victim).expect("read"), b"kept");
}

#[test]
fn a_fifo_with_no_reader_is_refused_by_the_write_opens_without_waiting() {
	let l = layout();
	let fifo = l.root.join("pipe");
	mkfifo(&fifo);
	let (root, path) = (l.root.clone(), fifo.clone());
	let (sender, receiver) = mpsc::channel();
	let worker = std::thread::spawn(move || {
		let lock = open_lock(&root, &path).map(|_| ());
		let append = open_append(&root, &path).map(|_| ());
		let _ = sender.send((lock, append));
	});
	let (lock, append) = receiver
		.recv_timeout(Duration::from_secs(2))
		.expect("the write opens returned within two seconds");
	worker.join().expect("join");
	for result in [lock, append] {
		let error = result.expect_err("a FIFO is not a regular file");
		assert_eq!(error.kind(), ErrorKind::InvalidInput);
		assert!(error.to_string().contains("not a regular file"), "{error}");
	}
}

#[test]
fn metadata_refuses_a_dangling_link_as_a_link() {
	let l = layout();
	symlink(l.root.join("missing"), l.root.join("dangling")).expect("symlink");
	assert_eq!(
		kind(metadata(&l.root, &l.root.join("dangling"))),
		ErrorKind::InvalidInput
	);
}
