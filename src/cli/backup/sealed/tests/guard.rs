use std::fs::Permissions;
use std::os::unix::fs::{PermissionsExt, symlink};

use super::*;

fn set_mode(path: &Path, mode: u32) {
	std::fs::set_permissions(path, Permissions::from_mode(mode)).expect("chmod");
}

fn refusal(recipient: &Path) -> Option<String> {
	Recipient::load(recipient).err()
}

#[test]
fn a_recipient_others_can_write_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (_, recipient) = pair(dir.path(), "key");
	for mode in [0o666, 0o664] {
		set_mode(&recipient, mode);
		let error = refusal(&recipient).expect("writable");
		assert!(error.contains("writable by group or others"), "{error}");
		assert!(error.contains("chmod go-w"), "{error}");
	}
	set_mode(&recipient, 0o644);
	assert_eq!(refusal(&recipient), None);
}

#[test]
fn a_recipient_in_a_directory_others_can_write_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let shared = dir.path().join("shared");
	std::fs::create_dir(&shared).expect("mkdir");
	let (_, recipient) = pair(&shared, "key");
	set_mode(&shared, 0o777);
	let error = refusal(&recipient).expect("replaceable");
	assert!(
		error.contains("directory group or others can write"),
		"{error}"
	);
	assert!(error.contains("chmod go-w"), "{error}");
	set_mode(&shared, 0o1777);
	assert_eq!(refusal(&recipient), None);
}

#[test]
fn a_recipient_in_a_directory_its_group_can_write_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let shared = dir.path().join("shared");
	std::fs::create_dir(&shared).expect("mkdir");
	let (_, recipient) = pair(&shared, "key");
	set_mode(&shared, 0o775);
	let error = refusal(&recipient).expect("replaceable");
	assert!(error.contains("chmod go-w"), "{error}");
	set_mode(&shared, 0o755);
	assert_eq!(refusal(&recipient), None);
}

#[test]
fn a_link_is_judged_by_the_file_it_leads_to() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (_, recipient) = pair(dir.path(), "key");
	let link = dir.path().join("link.pub");
	symlink(&recipient, &link).expect("link");
	assert_eq!(refusal(&link), None);
	set_mode(&recipient, 0o666);
	let error = refusal(&link).expect("writable target");
	assert!(error.contains("writable by group or others"), "{error}");
}

#[test]
fn an_identity_whose_handle_is_group_readable_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (identity, _) = pair(dir.path(), "key");
	let link = dir.path().join("link");
	symlink(&identity, &link).expect("link");
	Identity::load(&link).map(|_| ()).expect("private target");
	set_mode(&identity, 0o640);
	let error = Identity::load(&link).err().expect("group-readable");
	assert!(error.contains("chmod 600"), "{error}");
}
