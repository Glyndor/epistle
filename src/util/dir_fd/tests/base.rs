use std::ffi::OsStr;
use std::io::{ErrorKind, Read};
use std::os::fd::AsFd;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

use crate::util::dir_fd::{
	Probe, is_symlink_at, listing_path, make_dir_at, open_dir, open_dir_at, open_file_at, probe,
	set_mode,
};

fn mode(path: &Path) -> u32 {
	std::fs::metadata(path).expect("stat").permissions().mode() & 0o777
}

fn names(path: &Path) -> Vec<String> {
	let mut names: Vec<String> = std::fs::read_dir(path)
		.expect("list")
		.map(|entry| {
			entry
				.expect("entry")
				.file_name()
				.to_string_lossy()
				.into_owned()
		})
		.collect();
	names.sort();
	names
}

#[test]
fn a_plain_child_directory_opens_and_its_listing_is_that_directory() {
	let root = tempfile::tempdir().expect("tempdir");
	std::fs::create_dir(root.path().join("child")).expect("mkdir");
	std::fs::write(root.path().join("child").join("note"), "x").expect("write");
	let parent = open_dir(root.path()).expect("open root");
	let child = open_dir_at(parent.as_fd(), OsStr::new("child")).expect("open child");
	assert_eq!(
		names(&listing_path(child.as_fd())),
		vec!["note".to_string()]
	);
}

#[test]
fn the_listing_follows_the_descriptor_after_its_path_is_replaced() {
	let root = tempfile::tempdir().expect("tempdir");
	let dir = root.path().join("box");
	std::fs::create_dir(&dir).expect("mkdir");
	std::fs::write(dir.join("first"), "x").expect("write");
	let parent = open_dir(root.path()).expect("open root");
	let child = open_dir_at(parent.as_fd(), OsStr::new("box")).expect("open box");
	std::fs::rename(&dir, root.path().join("box-moved")).expect("rename");
	std::fs::create_dir(&dir).expect("mkdir");
	std::fs::write(dir.join("second"), "y").expect("write");
	assert_eq!(
		names(&listing_path(child.as_fd())),
		vec!["first".to_string()]
	);
}

#[test]
fn a_name_that_is_not_one_plain_component_is_refused_before_any_call() {
	let root = tempfile::tempdir().expect("tempdir");
	let parent = open_dir(root.path()).expect("open root");
	let bad = ["", ".", "..", "a/b", "a\0b"];
	for name in bad {
		let name = OsStr::new(name);
		let error = open_dir_at(parent.as_fd(), name).expect_err("refuse open");
		assert_eq!(error.kind(), ErrorKind::InvalidInput, "open {name:?}");
		let error = open_file_at(parent.as_fd(), name).expect_err("refuse file");
		assert_eq!(error.kind(), ErrorKind::InvalidInput, "file {name:?}");
		let error = make_dir_at(parent.as_fd(), name, 0o700).expect_err("refuse mkdir");
		assert_eq!(error.kind(), ErrorKind::InvalidInput, "mkdir {name:?}");
		let error = is_symlink_at(parent.as_fd(), name).expect_err("refuse stat");
		assert_eq!(error.kind(), ErrorKind::InvalidInput, "stat {name:?}");
	}
	assert!(names(root.path()).is_empty());
}

#[test]
fn a_link_at_a_name_is_refused_by_open_dir_at_and_its_target_is_untouched() {
	let outer = tempfile::tempdir().expect("tempdir");
	let root = outer.path().join("root");
	let target = outer.path().join("target");
	std::fs::create_dir(&root).expect("mkdir root");
	std::fs::create_dir(&target).expect("mkdir target");
	std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).expect("chmod");
	symlink(&target, root.join("link")).expect("symlink");
	let parent = open_dir(&root).expect("open root");
	let error = open_dir_at(parent.as_fd(), OsStr::new("link")).expect_err("refuse link");
	let code = error.raw_os_error();
	assert!(
		code == Some(libc::ELOOP) || code == Some(libc::ENOTDIR),
		"unexpected {error:?}"
	);
	assert!(is_symlink_at(parent.as_fd(), OsStr::new("link")).expect("stat"));
	assert!(matches!(
		probe(parent.as_fd(), OsStr::new("link")).expect("probe"),
		Probe::Link
	));
	assert_eq!(mode(&target), 0o755);
}

#[test]
fn a_file_is_refused_as_a_directory_and_is_not_a_link() {
	let root = tempfile::tempdir().expect("tempdir");
	std::fs::write(root.path().join("file"), "x").expect("write");
	let parent = open_dir(root.path()).expect("open root");
	let error = open_dir_at(parent.as_fd(), OsStr::new("file")).expect_err("refuse file");
	assert_eq!(error.raw_os_error(), Some(libc::ENOTDIR));
	assert!(!is_symlink_at(parent.as_fd(), OsStr::new("file")).expect("stat"));
	assert!(matches!(
		probe(parent.as_fd(), OsStr::new("file")).expect("probe"),
		Probe::NotDir
	));
}

#[test]
fn a_missing_name_is_missing_for_probe_and_not_found_for_open() {
	let root = tempfile::tempdir().expect("tempdir");
	let parent = open_dir(root.path()).expect("open root");
	let error = open_dir_at(parent.as_fd(), OsStr::new("gone")).expect_err("missing");
	assert_eq!(error.kind(), ErrorKind::NotFound);
	assert!(matches!(
		probe(parent.as_fd(), OsStr::new("gone")).expect("probe"),
		Probe::Missing
	));
}

#[test]
fn make_dir_at_creates_owner_only_and_refuses_an_existing_name() {
	let root = tempfile::tempdir().expect("tempdir");
	let parent = open_dir(root.path()).expect("open root");
	make_dir_at(parent.as_fd(), OsStr::new("new"), 0o700).expect("mkdir");
	assert_eq!(mode(&root.path().join("new")), 0o700);
	let error = make_dir_at(parent.as_fd(), OsStr::new("new"), 0o700).expect_err("exists");
	assert_eq!(error.kind(), ErrorKind::AlreadyExists);
	std::fs::write(root.path().join("file"), "x").expect("write");
	let error = make_dir_at(parent.as_fd(), OsStr::new("file"), 0o700).expect_err("file");
	assert_eq!(error.kind(), ErrorKind::AlreadyExists);
}

#[test]
fn set_mode_changes_the_open_directory_and_not_a_later_path() {
	let root = tempfile::tempdir().expect("tempdir");
	let dir = root.path().join("loose");
	std::fs::create_dir(&dir).expect("mkdir");
	std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
	let parent = open_dir(root.path()).expect("open root");
	let fd = open_dir_at(parent.as_fd(), OsStr::new("loose")).expect("open");
	set_mode(fd.as_fd(), 0o700).expect("fchmod");
	assert_eq!(mode(&dir), 0o700);
}

#[test]
fn open_file_at_reads_a_regular_file_and_refuses_a_link_at_the_name() {
	let outer = tempfile::tempdir().expect("tempdir");
	let root = outer.path().join("root");
	std::fs::create_dir(&root).expect("mkdir");
	std::fs::write(root.join("plain"), "hello").expect("write");
	std::fs::write(outer.path().join("secret"), "outside").expect("write");
	symlink(outer.path().join("secret"), root.join("link")).expect("symlink");
	let parent = open_dir(&root).expect("open root");
	let mut text = String::new();
	open_file_at(parent.as_fd(), OsStr::new("plain"))
		.expect("open plain")
		.read_to_string(&mut text)
		.expect("read");
	assert_eq!(text, "hello");
	let error = open_file_at(parent.as_fd(), OsStr::new("link")).expect_err("link");
	assert_eq!(error.raw_os_error(), Some(libc::ELOOP));
	let error = open_file_at(parent.as_fd(), OsStr::new("absent")).expect_err("absent");
	assert_eq!(error.kind(), ErrorKind::NotFound);
}

#[test]
fn open_dir_follows_a_link_because_it_is_for_a_trusted_root() {
	let outer = tempfile::tempdir().expect("tempdir");
	let real = outer.path().join("real");
	std::fs::create_dir(&real).expect("mkdir");
	symlink(&real, outer.path().join("alias")).expect("symlink");
	let fd = open_dir(&outer.path().join("alias")).expect("open through the link");
	assert_eq!(names(&listing_path(fd.as_fd())), Vec::<String>::new());
}
