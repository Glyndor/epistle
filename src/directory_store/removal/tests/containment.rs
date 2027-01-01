//! The account root that removal deletes must be one plain directory name
//! under `accounts/`, and a link there must stay visible to the caller.

use super::*;

#[test]
fn account_root_refuses_names_that_leave_accounts() {
	let outer = tempfile::tempdir().expect("tempdir");
	let data = outer.path().join("data");
	std::fs::create_dir_all(data.join("accounts")).expect("accounts");
	for name in ["../evil", "..", ".", "a/b", ""] {
		let error = account_root(&data, name).expect_err(name);
		assert_eq!(error.kind(), ErrorKind::InvalidInput, "{name:?}");
	}
}

#[test]
fn account_root_names_the_account_directory() {
	let outer = tempfile::tempdir().expect("tempdir");
	let data = outer.path().canonicalize().expect("canonical").join("data");
	std::fs::create_dir_all(data.join("accounts/alice")).expect("alice");
	assert_eq!(
		account_root(&data, "alice").expect("root"),
		data.join("accounts/alice")
	);
}

#[cfg(unix)]
#[test]
fn a_link_at_the_account_root_is_still_refused_by_the_removal() {
	let outer = tempfile::tempdir().expect("tempdir");
	let data = outer.path().canonicalize().expect("canonical").join("data");
	std::fs::create_dir_all(data.join("accounts/bob")).expect("bob");
	std::os::unix::fs::symlink(data.join("accounts/bob"), data.join("accounts/alice"))
		.expect("link");
	let root = account_root(&data, "alice").expect("root");
	let error = remove_mailbox_dir(&root).expect_err("link at the root");
	assert_eq!(error.kind(), ErrorKind::InvalidInput);
	assert!(data.join("accounts/bob").is_dir());
}

#[test]
fn the_removal_of_a_moved_account_takes_its_folder_and_its_link() {
	let outer = tempfile::tempdir().expect("tempdir");
	let data = outer.path().canonicalize().expect("canonical").join("data");
	std::fs::create_dir_all(data.join("accounts/alice/new")).expect("alice");
	std::fs::write(data.join("accounts/alice/new/one.eml"), "one").expect("message");
	let id = AccountId::new();
	let accounts = [("alice".to_string(), id)];
	assert_eq!(
		crate::directory_store::account_layout::adopt(&data, &accounts).expect("move"),
		1
	);
	let folder = data.join("accounts/by-id").join(id.to_string());
	let root = account_root(&data, "alice").expect("root");
	assert_eq!(root, folder);
	// The directory `new`, its message, and the root: the record of the name
	// is not a file of the mailbox.
	assert_eq!(remove_mailbox_dir(&root).expect("remove"), 3);
	unlink_account(&data, "alice").expect("unlink");
	assert!(!folder.exists());
	assert!(std::fs::symlink_metadata(data.join("accounts/alice")).is_err());
}
