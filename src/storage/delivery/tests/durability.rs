//! A delivery syncs the directory the message was renamed into and the ones
//! above it. The sync itself cannot be observed, so these tests take away the
//! read permission it needs to open a directory, which nothing else in a
//! delivery needs: a delivery that skipped the sync would still succeed.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use super::base::{directory, message};
use super::*;
use crate::storage::delivery::io::sync_up_to;

/// Deliver to alice twice, the second time with `locked` writable but not
/// readable, and expect that one to fail.
fn refuses_when_unsyncable(locked: &str) {
	let dir = tempfile::tempdir().expect("tempdir");
	let delivery = LocalDelivery::new(dir.path(), directory()).expect("create delivery");
	delivery
		.deliver(message(&["alice@example.org"]))
		.expect("a first delivery succeeds");

	let locked: &Path = &dir.path().join(locked);
	let set = |mode| fs::set_permissions(locked, fs::Permissions::from_mode(mode)).expect("chmod");
	set(0o300);
	// Root opens any directory, so there is nothing to observe.
	let privileged = fs::File::open(locked).is_ok();
	let result = delivery.deliver(message(&["alice@example.org"]));
	set(0o700);

	if !privileged {
		assert!(
			matches!(result, Err(SinkError::Unavailable(_))),
			"{result:?}"
		);
	}
}

#[test]
fn the_directory_above_the_mailbox_is_synced() {
	refuses_when_unsyncable("accounts");
}

#[test]
fn the_data_directory_is_synced() {
	refuses_when_unsyncable("");
}

/// Run `sync_up_to` with `locked` unreadable, then restore it so the
/// temporary directory can be removed. `None` when the process can still
/// open `locked` (root), because there is nothing to observe then.
fn sync_with_unreadable(
	locked: &Path,
	leaf: &Path,
	data_dir: &Path,
) -> Option<std::io::Result<()>> {
	let set = |mode| fs::set_permissions(locked, fs::Permissions::from_mode(mode)).expect("chmod");
	set(0o300);
	let privileged = fs::File::open(locked).is_ok();
	let result = sync_up_to(leaf, data_dir);
	set(0o700);
	(!privileged).then_some(result)
}

#[test]
fn a_middle_directory_that_cannot_be_read_fails_the_sync() {
	let dir = tempfile::tempdir().expect("tempdir");
	let leaf = dir.path().join("accounts/alice/new");
	fs::create_dir_all(&leaf).expect("mkdir");
	let locked = dir.path().join("accounts/alice");
	if let Some(result) = sync_with_unreadable(&locked, &leaf, dir.path()) {
		assert!(
			matches!(&result, Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied),
			"{result:?}"
		);
	}
}

#[test]
fn a_leaf_directory_that_cannot_be_read_fails_the_sync() {
	let dir = tempfile::tempdir().expect("tempdir");
	let leaf = dir.path().join("accounts/alice");
	fs::create_dir_all(&leaf).expect("mkdir");
	if let Some(result) = sync_with_unreadable(&leaf, &leaf, dir.path()) {
		assert!(
			matches!(&result, Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied),
			"{result:?}"
		);
	}
}

#[test]
fn a_data_directory_that_does_not_exist_is_not_found() {
	let dir = tempfile::tempdir().expect("tempdir");
	let missing = dir.path().join("missing");
	let result = sync_up_to(&missing.join("accounts/alice"), &missing);
	assert!(
		matches!(&result, Err(e) if e.kind() == std::io::ErrorKind::NotFound),
		"{result:?}"
	);
}

#[test]
fn a_symlinked_data_directory_and_leaf_are_synced() {
	let dir = tempfile::tempdir().expect("tempdir");
	let real = dir.path().join("real");
	let link = dir.path().join("link");
	fs::create_dir_all(real.join("accounts/alice")).expect("mkdir");
	std::os::unix::fs::symlink(&real, &link).expect("symlink");
	let locked = real.join("accounts/alice");
	let leaf = link.join("accounts/alice");
	if let Some(result) = sync_with_unreadable(&locked, &leaf, &link) {
		assert!(
			matches!(&result, Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied),
			"{result:?}"
		);
	}
}
