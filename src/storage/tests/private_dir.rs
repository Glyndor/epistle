use std::ffi::OsStr;
use std::os::unix::fs::{PermissionsExt, symlink};

use crate::storage::create_private_dir;
use crate::storage::private_dir::hook;

fn mode(path: &std::path::Path) -> u32 {
	std::fs::metadata(path).expect("stat").permissions().mode() & 0o777
}

#[test]
fn creates_nested_dirs_owner_only() {
	let root = tempfile::tempdir().expect("tempdir");
	let leaf = root.path().join("a").join("b").join("c");
	create_private_dir(root.path(), &leaf).expect("create");
	assert_eq!(mode(&leaf), 0o700);
	assert_eq!(mode(&root.path().join("a")), 0o700);
	assert_eq!(mode(&root.path().join("a").join("b")), 0o700);
}

#[test]
fn tightens_an_existing_loose_dir() {
	let root = tempfile::tempdir().expect("tempdir");
	let dir = root.path().join("loose");
	std::fs::create_dir(&dir).expect("mkdir");
	std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
	create_private_dir(root.path(), &dir).expect("create");
	assert_eq!(mode(&dir), 0o700);
}

#[test]
fn refuses_a_path_that_escapes_through_dot_dot() {
	let outer = tempfile::tempdir().expect("tempdir");
	let root = outer.path().join("root");
	std::fs::create_dir(&root).expect("mkdir");
	let escaped = root.join("..").join("outside");
	let error = create_private_dir(&root, &escaped).expect_err("must refuse");
	assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
	assert!(!outer.path().join("outside").exists());
}

#[test]
fn refuses_a_symlink_pointing_outside_the_root() {
	let outer = tempfile::tempdir().expect("tempdir");
	let root = outer.path().join("root");
	let target = outer.path().join("target");
	std::fs::create_dir(&root).expect("mkdir root");
	std::fs::create_dir(&target).expect("mkdir target");
	symlink(&target, root.join("link")).expect("symlink");
	let error = create_private_dir(&root, &root.join("link").join("child")).expect_err("refuse");
	assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
	assert!(!target.join("child").exists());
}

#[test]
fn refuses_a_dangling_link_inside_the_root() {
	let outer = tempfile::tempdir().expect("tempdir");
	let root = outer.path().join("root");
	std::fs::create_dir(&root).expect("mkdir root");
	symlink(outer.path().join("missing"), root.join("link")).expect("symlink");
	let error = create_private_dir(&root, &root.join("link")).expect_err("refuse");
	assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
	assert!(!outer.path().join("missing").exists());
}

#[test]
fn a_dangling_link_as_a_middle_component_is_refused_and_creates_nothing_at_its_target() {
	let outer = tempfile::tempdir().expect("tempdir");
	let root = outer.path().join("root");
	std::fs::create_dir(&root).expect("mkdir root");
	symlink(outer.path().join("missing"), root.join("link")).expect("symlink");
	let error = create_private_dir(&root, &root.join("link").join("child")).expect_err("refuse");
	assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
	assert!(!outer.path().join("missing").exists());
}

#[test]
fn a_planted_leaf_link_outside_the_root_is_refused_and_its_target_untouched() {
	let outer = tempfile::tempdir().expect("tempdir");
	let root = outer.path().join("root");
	let target = outer.path().join("target");
	std::fs::create_dir(&root).expect("mkdir root");
	std::fs::create_dir(&target).expect("mkdir target");
	std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).expect("chmod");
	symlink(&target, root.join("leaf")).expect("symlink");
	let error = create_private_dir(&root, &root.join("leaf")).expect_err("refuse");
	assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
	assert_eq!(mode(&target), 0o755);
}

#[test]
fn two_threads_creating_the_same_dir_both_succeed() {
	for round in 0..20 {
		let root = tempfile::tempdir().expect("tempdir");
		let leaf = root.path().join(format!("day{round}")).join("x");
		let barrier = std::sync::Barrier::new(2);
		std::thread::scope(|scope| {
			let work = || {
				barrier.wait();
				create_private_dir(root.path(), &leaf)
			};
			let first = scope.spawn(work);
			let second = scope.spawn(work);
			first.join().expect("join").expect("first");
			second.join().expect("join").expect("second");
		});
		assert_eq!(mode(&leaf), 0o700);
	}
}

#[test]
fn a_missing_root_is_created_owner_only() {
	let outer = tempfile::tempdir().expect("tempdir");
	let root = outer.path().join("not").join("yet");
	create_private_dir(&root, &root.join("child")).expect("create");
	assert_eq!(mode(&root), 0o700);
	assert_eq!(mode(&root.join("child")), 0o700);
}

#[test]
fn a_name_with_dots_inside_is_an_ordinary_name() {
	let root = tempfile::tempdir().expect("tempdir");
	let dir = root.path().join("a..b");
	create_private_dir(root.path(), &dir).expect("create");
	assert_eq!(mode(&dir), 0o700);
}

#[test]
fn a_non_utf8_name_is_an_ordinary_name() {
	use std::os::unix::ffi::OsStrExt;
	let root = tempfile::tempdir().expect("tempdir");
	let dir = root.path().join(std::ffi::OsStr::from_bytes(b"caf\xe9"));
	create_private_dir(root.path(), &dir).expect("create");
	assert_eq!(mode(&dir), 0o700);
}

#[test]
fn a_regular_file_at_the_leaf_is_already_exists() {
	let root = tempfile::tempdir().expect("tempdir");
	let file = root.path().join("file");
	std::fs::write(&file, b"x").expect("write");
	let error = create_private_dir(root.path(), &file).expect_err("refuse");
	assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
}

#[test]
fn a_path_outside_the_root_is_refused() {
	let outer = tempfile::tempdir().expect("tempdir");
	let root = outer.path().join("root");
	std::fs::create_dir(&root).expect("mkdir");
	let error = create_private_dir(&root, &outer.path().join("sibling")).expect_err("refuse");
	assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
	assert!(!outer.path().join("sibling").exists());
}

#[test]
fn a_root_that_is_a_link_is_followed() {
	let outer = tempfile::tempdir().expect("tempdir");
	let real = outer.path().join("real");
	std::fs::create_dir(&real).expect("mkdir");
	let root = outer.path().join("root");
	symlink(&real, &root).expect("symlink");
	create_private_dir(&root, &root.join("child")).expect("create");
	assert_eq!(mode(&real.join("child")), 0o700);
}

#[test]
fn a_leaf_link_resolving_inside_the_root_is_allowed() {
	let root = tempfile::tempdir().expect("tempdir");
	let real = root.path().join("real");
	std::fs::create_dir(&real).expect("mkdir");
	symlink(&real, root.path().join("alias")).expect("symlink");
	create_private_dir(root.path(), &root.path().join("alias")).expect("create");
	assert_eq!(mode(&real), 0o700);
}

#[test]
fn a_preexisting_parent_is_left_as_it_was_and_the_leaf_is_tightened() {
	let root = tempfile::tempdir().expect("tempdir");
	let parent = root.path().join("parent");
	std::fs::create_dir(&parent).expect("mkdir");
	std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755)).expect("chmod");
	create_private_dir(root.path(), &parent.join("leaf")).expect("create");
	assert_eq!(mode(&parent), 0o755);
	assert_eq!(mode(&parent.join("leaf")), 0o700);
}

#[test]
fn a_missing_root_is_created_owner_only_one_name_at_a_time() {
	let outer = tempfile::tempdir().expect("tempdir");
	let root = outer.path().join("x").join("y").join("root");
	let leaf = root.join("leaf");
	create_private_dir(&root, &leaf).expect("create");
	assert_eq!(mode(&leaf), 0o700);
	assert_eq!(mode(&root), 0o700);
	assert_eq!(mode(&outer.path().join("x").join("y")), 0o700);
}

#[test]
fn a_root_behind_a_dangling_link_is_refused() {
	let outer = tempfile::tempdir().expect("tempdir");
	let link = outer.path().join("link");
	symlink(outer.path().join("missing"), &link).expect("symlink");
	let root = link.join("root");
	let error = create_private_dir(&root, &root.join("leaf")).expect_err("refuse");
	assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
	assert!(!outer.path().join("missing").exists());
}

#[test]
fn a_child_swapped_for_a_link_out_of_the_root_after_its_parent_is_open_is_refused() {
	let outer = tempfile::tempdir().expect("tempdir");
	let root = outer.path().join("root");
	let outside = outer.path().join("outside");
	std::fs::create_dir(&root).expect("mkdir root");
	std::fs::create_dir(root.join("child")).expect("mkdir child");
	std::fs::create_dir(&outside).expect("mkdir outside");
	std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o755)).expect("chmod");
	std::fs::write(outside.join("keep"), "outside").expect("write");
	let (hook_root, hook_outside) = (root.clone(), outside.clone());
	hook::set(move |_parent, name| {
		assert_eq!(name, OsStr::new("child"));
		std::fs::rename(hook_root.join("child"), hook_root.join("child-moved")).expect("rename");
		symlink(&hook_outside, hook_root.join("child")).expect("symlink");
	});
	let error = create_private_dir(&root, &root.join("child").join("leaf")).expect_err("refuse");
	assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
	assert!(!outside.join("leaf").exists());
	assert_eq!(mode(&outside), 0o755);
	assert_eq!(
		std::fs::read(outside.join("keep")).expect("read"),
		b"outside"
	);
}

#[test]
fn a_link_in_the_middle_of_the_path_that_leads_inside_the_root_is_followed() {
	let root = tempfile::tempdir().expect("tempdir");
	let real = root.path().join("real");
	std::fs::create_dir(&real).expect("mkdir");
	std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o755)).expect("chmod");
	symlink(&real, root.path().join("alias")).expect("symlink");
	create_private_dir(root.path(), &root.path().join("alias").join("child")).expect("create");
	assert_eq!(mode(&real.join("child")), 0o700);
	assert_eq!(mode(&real), 0o755);
}

#[test]
fn a_loop_of_links_inside_the_root_is_refused_without_hanging() {
	let root = tempfile::tempdir().expect("tempdir");
	symlink(root.path().join("b"), root.path().join("a")).expect("symlink");
	symlink(root.path().join("a"), root.path().join("b")).expect("symlink");
	let error =
		create_private_dir(root.path(), &root.path().join("a").join("x")).expect_err("refuse");
	assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
	assert!(std::fs::symlink_metadata(root.path().join("a")).is_ok());
}

/// Install a hook that turns every child it is asked about into a link to a
/// fresh directory inside the root, and installs itself again.
fn swap_every_step(root: std::path::PathBuf, calls: std::rc::Rc<std::cell::Cell<usize>>) {
	hook::set(move |parent, name| {
		let call = calls.get() + 1;
		calls.set(call);
		let target = root.join(format!("gen{call}"));
		std::fs::create_dir(&target).expect("mkdir target");
		let probed = parent.join(name);
		match std::fs::symlink_metadata(&probed) {
			Ok(meta) if meta.file_type().is_symlink() => {
				std::fs::remove_file(&probed).expect("unlink");
			}
			Ok(_) => std::fs::remove_dir(&probed).expect("rmdir"),
			Err(_) => {}
		}
		symlink(&target, &probed).expect("symlink");
		swap_every_step(root.clone(), calls.clone());
	});
}

#[test]
fn links_swapped_in_at_every_step_are_refused_after_the_bound() {
	let outer = tempfile::tempdir().expect("tempdir");
	let root = outer.path().canonicalize().expect("canonicalize");
	let calls = std::rc::Rc::new(std::cell::Cell::new(0));
	swap_every_step(root.clone(), calls.clone());
	let error = create_private_dir(&root, &root.join("t").join("leaf")).expect_err("refuse");
	assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
	assert!(
		calls.get() <= 9,
		"restarts are bounded, got {}",
		calls.get()
	);
	assert!(!root.join("gen9").join("leaf").exists());
}

#[test]
fn a_regular_file_in_the_middle_of_the_path_is_already_exists_and_keeps_its_content() {
	let root = tempfile::tempdir().expect("tempdir");
	let file = root.path().join("file");
	std::fs::write(&file, b"keep").expect("write");
	let error = create_private_dir(root.path(), &file.join("child")).expect_err("refuse");
	assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
	assert_eq!(std::fs::read(&file).expect("read"), b"keep");
	assert!(!file.join("child").exists());
}

#[test]
fn a_link_to_the_root_itself_is_followed_and_the_child_is_made_inside_the_root() {
	let outer = tempfile::tempdir().expect("tempdir");
	let root = outer.path().join("root");
	std::fs::create_dir(&root).expect("mkdir");
	symlink(".", root.join("self")).expect("symlink");
	create_private_dir(&root, &root.join("self").join("x")).expect("create");
	assert_eq!(mode(&root.join("x")), 0o700);
	assert_eq!(
		std::fs::read_dir(outer.path()).expect("read").count(),
		1,
		"nothing is created outside the root"
	);
}

#[test]
fn an_existing_root_is_tightened_to_owner_only_and_gets_no_entry() {
	let root = tempfile::tempdir().expect("tempdir");
	std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o755)).expect("chmod");
	create_private_dir(root.path(), root.path()).expect("create");
	assert_eq!(mode(root.path()), 0o700);
	assert_eq!(std::fs::read_dir(root.path()).expect("read").count(), 0);
}
