//! The start sweeps the staging files a crash left, once the privileges are
//! dropped, and the WebDAV walk of the same files runs off the runtime.

use std::path::Path;
use std::time::{Duration, SystemTime};

/// A file of `name` in `dir` (made if needed) whose modification time is two
/// hours back, as a file a crash left behind would be.
fn aged_file(dir: &Path, name: &str) -> std::path::PathBuf {
	std::fs::create_dir_all(dir).expect("mkdir");
	let path = dir.join(name);
	std::fs::write(&path, b"partial").expect("write");
	std::fs::File::options()
		.write(true)
		.open(&path)
		.expect("open")
		.set_modified(SystemTime::now() - Duration::from_secs(7_200))
		.expect("age");
	path
}

#[cfg(unix)]
#[test]
fn an_unwritable_data_dir_still_removes_the_staging_files_a_crash_left() {
	use std::os::unix::fs::PermissionsExt;
	// SAFETY: geteuid cannot fail.
	if unsafe { libc::geteuid() } == 0 {
		return; // root writes into a read-only directory: this refusal does not apply.
	}
	let dir = tempfile::tempdir().expect("data directory");
	let root = dir.path();
	let staged = aged_file(&root.join("accounts/alice/tmp"), "0001.eml");
	std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o500)).expect("read-only");
	super::super::startup::prepare_data_dir(root, std::time::SystemTime::now());
	std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o700)).expect("restore");
	assert!(!staged.exists(), "the staging file a crash left is removed");
}

#[test]
fn the_webdav_walk_removes_only_the_old_staging_files_and_is_joinable() {
	let dir = tempfile::tempdir().expect("data directory");
	let root = dir.path();
	// Older than the day the sweep waits for.
	let old = root.join("accounts/alice/dav/old.dav-staging");
	std::fs::create_dir_all(old.parent().expect("a directory")).expect("mkdir");
	std::fs::write(&old, b"partial").expect("write");
	std::fs::File::options()
		.write(true)
		.open(&old)
		.expect("open")
		.set_modified(SystemTime::now() - Duration::from_secs(25 * 3600))
		.expect("age");
	let young = root.join("accounts/alice/dav/young.dav-staging");
	std::fs::write(&young, b"partial").expect("write");
	super::super::webdav::spawn_staging_sweep(root.to_path_buf())
		.join()
		.expect("sweep");
	assert!(!old.exists(), "the old staging file is removed");
	assert!(young.exists(), "a staging file inside the TTL is kept");
}
