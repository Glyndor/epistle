//! The staging files of mailboxes are swept at start, once they are old
//! enough to be left by a crash, and nothing else is.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// Write `relative` under the account `alice` of `root`.
fn write(root: &Path, relative: &str) -> PathBuf {
	let path = root.join("accounts").join("alice").join(relative);
	std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
	std::fs::write(&path, b"message").expect("write");
	path
}

/// Set `path` back two hours, as a file a crash left behind would be.
fn age(path: &Path) {
	let two_hours_ago = SystemTime::now() - Duration::from_secs(7_200);
	std::fs::File::options()
		.write(true)
		.open(path)
		.expect("open")
		.set_modified(two_hours_ago)
		.expect("set the age");
}

#[test]
fn a_staging_file_of_the_account_or_of_a_folder_is_removed_and_the_mail_is_kept() {
	let dir = tempfile::tempdir().expect("tempdir");
	let root = dir.path();
	let staged = write(root, "tmp/0001.eml");
	let folder_staged = write(root, "folders/Work/tmp/0002.eml");
	age(&staged);
	age(&folder_staged);
	let inbox = write(root, "new/0003.eml");
	let folder = write(root, "folders/Work/new/0004.eml");
	// A folder called tmp keeps its mail: that mail is in its new directory.
	let folder_named_tmp = write(root, "folders/tmp/new/0005.eml");

	assert_eq!(crate::storage::sweep_staging(root).expect("sweep"), 2);
	assert!(!staged.exists());
	assert!(!folder_staged.exists());
	for kept in [inbox, folder, folder_named_tmp] {
		assert!(kept.exists(), "{}", kept.display());
	}
}

#[test]
fn a_young_staging_file_is_kept_for_the_writer_that_may_still_fill_it() {
	let dir = tempfile::tempdir().expect("tempdir");
	let filling = write(dir.path(), "tmp/0007.eml");

	assert_eq!(crate::storage::sweep_staging(dir.path()).expect("sweep"), 0);
	assert!(filling.exists());
}

#[cfg(unix)]
#[test]
fn a_link_named_tmp_is_not_followed() {
	let dir = tempfile::tempdir().expect("tempdir");
	let outside = dir.path().join("outside");
	std::fs::create_dir_all(&outside).expect("mkdir");
	let kept = outside.join("0006.eml");
	std::fs::write(&kept, b"elsewhere").expect("write");
	let account = dir.path().join("accounts").join("alice");
	std::fs::create_dir_all(&account).expect("mkdir");
	std::os::unix::fs::symlink(&outside, account.join("tmp")).expect("link");

	assert_eq!(crate::storage::sweep_staging(dir.path()).expect("sweep"), 0);
	assert!(kept.exists());
}

/// A staging file is removed from an hour old and kept under it.
#[test]
fn a_staging_file_is_removed_from_an_hour_old_and_kept_younger() {
	for (age_secs, removed) in [(3_599, 0), (3_600, 1)] {
		let dir = tempfile::tempdir().expect("tempdir");
		let staged = write(dir.path(), "tmp/0009.eml");
		std::fs::File::options()
			.write(true)
			.open(&staged)
			.expect("open")
			.set_modified(SystemTime::now() - Duration::from_secs(age_secs))
			.expect("set the age");

		assert_eq!(
			crate::storage::sweep_staging(dir.path()).expect("sweep"),
			removed,
			"at {age_secs} seconds"
		);
		assert_eq!(staged.exists(), removed == 0, "at {age_secs} seconds");
	}
}

/// A folder that is a link to a directory outside the data directory is not
/// read: the staging file behind it is kept.
#[cfg(unix)]
#[test]
fn a_folder_that_is_a_link_is_not_followed() {
	let dir = tempfile::tempdir().expect("tempdir");
	let outside = dir.path().join("outside");
	let kept = outside.join("tmp").join("0008.eml");
	std::fs::create_dir_all(kept.parent().expect("parent")).expect("mkdir");
	std::fs::write(&kept, b"elsewhere").expect("write");
	age(&kept);
	let folders = dir.path().join("accounts").join("alice").join("folders");
	std::fs::create_dir_all(&folders).expect("mkdir");
	std::os::unix::fs::symlink(&outside, folders.join("Work")).expect("link");

	assert_eq!(crate::storage::sweep_staging(dir.path()).expect("sweep"), 0);
	assert!(kept.exists());
}
