//! The operator's key file is checked before a root run copies it: the same
//! rule the reader applies to a direct run, with nothing copied on a refusal.

use super::*;

fn private_dir() -> tempfile::TempDir {
	let dir = tempfile::tempdir().unwrap();
	fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).unwrap();
	dir
}

fn encrypt_to(path: &Path) -> Vec<OsString> {
	os(&["backup", "create", "--encrypt-to", path.to_str().unwrap()])
}

fn identity(path: &Path) -> Vec<OsString> {
	os(&["restore", "--identity", path.to_str().unwrap()])
}

/// Refused as `account`, with the owner recording every hand-over: a
/// refusal hands nothing to the account and leaves no staging directory.
fn refused_as(account: u32, line: &[OsString], home: &Path) -> String {
	let owner = Owner::default();
	let error = Stage::prepare_with(line, home, account, &owner.chown(), table::STAGED)
		.err()
		.expect("refused");
	assert!(owner.handed().is_empty(), "nothing is copied");
	assert!(entries(home).is_empty(), "a refused stage leaves nothing");
	error.to_string()
}

#[test]
fn a_recipient_writable_by_others_is_refused_before_anything_is_copied() {
	let (home, keys) = (tempfile::tempdir().unwrap(), private_dir());
	let path = keys.path().join("recipient.pub");
	write(&path, "key", 0o666);
	let error = refused_as(me(), &encrypt_to(&path), home.path());
	assert!(error.contains("run chmod go-w"), "{error}");
}

#[test]
fn a_recipient_in_a_directory_others_can_write_is_refused() {
	let (home, keys) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
	fs::set_permissions(keys.path(), Permissions::from_mode(0o777)).unwrap();
	let path = keys.path().join("recipient.pub");
	write(&path, "key", 0o644);
	let error = refused_as(me(), &encrypt_to(&path), home.path());
	assert!(error.contains("can be replaced"), "{error}");
}

#[test]
fn a_recipient_owned_by_a_third_uid_is_refused() {
	if me() == 0 {
		return; // root owns every file it makes, and the guard always accepts root
	}
	let (home, keys) = (tempfile::tempdir().unwrap(), private_dir());
	let path = keys.path().join("recipient.pub");
	write(&path, "key", 0o644);
	let error = refused_as(me() + 1, &encrypt_to(&path), home.path());
	assert!(error.contains("run chown root on it"), "{error}");
	assert!(error.contains("service account"), "{error}");
}

#[test]
fn an_identity_owned_by_another_uid_is_refused_before_anything_is_copied() {
	if me() == 0 {
		return; // root owns every file it makes, and the guard always accepts root
	}
	let (home, keys) = (tempfile::tempdir().unwrap(), private_dir());
	let path = keys.path().join("identity.key");
	write(&path, "key", 0o600);
	let error = refused_as(me() + 1, &identity(&path), home.path());
	assert!(error.contains("run chown root on it"), "{error}");
}

#[test]
fn an_identity_owned_by_the_trusted_uid_is_staged() {
	let (home, keys) = (tempfile::tempdir().unwrap(), private_dir());
	let path = keys.path().join("identity.key");
	write(&path, "key", 0o600);
	let owner = Owner::default();
	let stage = Stage::prepare_with(
		&identity(&path),
		home.path(),
		me(),
		&owner.chown(),
		table::STAGED,
	);
	assert!(stage.is_ok(), "an identity the account owns is staged");
}

#[test]
fn a_symlink_to_a_good_recipient_is_refused_as_a_link() {
	let (home, keys) = (tempfile::tempdir().unwrap(), private_dir());
	let target = keys.path().join("recipient.pub");
	write(&target, "key", 0o644);
	let link = keys.path().join("link.pub");
	std::os::unix::fs::symlink(&target, &link).unwrap();
	let error = refused_as(me(), &encrypt_to(&link), home.path());
	assert!(error.contains("is a symbolic link"), "{error}");
}

#[test]
fn an_identity_readable_by_others_is_refused_before_anything_is_copied() {
	let (home, keys) = (tempfile::tempdir().unwrap(), private_dir());
	let path = keys.path().join("identity.key");
	write(&path, "key", 0o644);
	let error = refused_as(me(), &identity(&path), home.path());
	assert!(error.contains("run chmod 600"), "{error}");
}

#[test]
fn a_recipient_mode_0644_owned_by_the_account_is_staged() {
	let (home, keys) = (tempfile::tempdir().unwrap(), private_dir());
	let path = keys.path().join("recipient.pub");
	write(&path, "key", 0o644);
	let owner = Owner::default();
	let stage = Stage::prepare_with(
		&encrypt_to(&path),
		home.path(),
		me(),
		&owner.chown(),
		table::STAGED,
	);
	assert!(stage.is_ok(), "a recipient the account owns is staged");
}
