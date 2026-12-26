//! Encryption at rest and a change of its key.

use std::os::unix::fs::PermissionsExt;

use super::*;
use crate::config::Storage;
use crate::storage::KeyOwner;
use crate::storage::rekey::{self, NoHooks};

fn key(dir: &Path, name: &str) -> std::path::PathBuf {
	let path = dir.join(name);
	std::fs::write(
		&path,
		crate::storage::generate_key_base64().expect("csprng"),
	)
	.expect("key");
	std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
	path
}

fn with(current: &Path, retired: &[&Path]) -> MessageCrypto {
	MessageCrypto::from_config(Some(&Storage {
		encrypt_at_rest: true,
		encryption_key_file: Some(current.to_path_buf()),
		retired_key_files: retired.iter().map(|path| path.to_path_buf()).collect(),
		..Storage::default()
	}))
	.expect("crypto")
}

fn lookup(dir: &Path) -> Vec<String> {
	std::fs::read_to_string(file(dir, ".thread_keys"))
		.expect("lookup")
		.lines()
		.skip(1)
		.map(str::to_string)
		.collect()
}

#[test]
fn a_change_of_key_changes_no_id() {
	let keys = tempfile::tempdir().expect("keys");
	let (dir, _) = plain();
	let old = key(keys.path(), "old.key");
	let new = key(keys.path(), "new.key");
	let before = with(&old, &[]);
	let first = append(dir.path(), &message("1", "Plan", ""), &before);
	let reply = append(dir.path(), &message("2", "Re: Plan", "<1@x>"), &before);
	assert!(
		lookup(dir.path()).iter().all(|line| !line.contains(' ')),
		"sealed"
	);

	// The messages move to the new key; the lines under the old one can no
	// longer be opened and are worked out again.
	let both = with(&new, &[&old]);
	rekey::rekey_account(
		&both,
		dir.path(),
		"alice",
		&KeyOwner::Server,
		false,
		&mut NoHooks,
	)
	.expect("rekey");
	let after = with(&new, &[]);
	assert_eq!(saved(dir.path(), first, &after), Some(first));
	assert_eq!(saved(dir.path(), reply, &after), Some(first));
	let third = append(dir.path(), &message("3", "Re: Plan", "<2@x>"), &after);
	assert_eq!(saved(dir.path(), third, &after), Some(first));
}

#[test]
fn lines_under_a_retired_key_are_sealed_again() {
	let keys = tempfile::tempdir().expect("keys");
	let (dir, _) = plain();
	let old = key(keys.path(), "old.key");
	let new = key(keys.path(), "new.key");
	let first = append(dir.path(), &message("1", "Plan", ""), &with(&old, &[]));
	let both = with(&new, &[&old]);
	assert_eq!(saved(dir.path(), first, &both), Some(first));
	let after = with(&new, &[]);
	for line in lookup(dir.path()) {
		use base64::Engine;
		let sealed = base64::engine::general_purpose::STANDARD
			.decode(line)
			.expect("base64");
		after.open_owned(&sealed).expect("under the new key");
	}
}

#[test]
fn a_lookup_line_written_in_plain_text_is_sealed_by_the_next_reader() {
	let keydir = tempfile::tempdir().expect("keys");
	let (dir, plain_crypto) = plain();
	let first = append(dir.path(), &message("1", "Plan", ""), &plain_crypto);
	let before = lookup(dir.path());
	assert!(before.iter().all(|line| line.contains(' ')), "plain before");
	let sealed = with(&key(keydir.path(), "current.key"), &[]);
	let parsed = crate::imap::threads::keys::parse(&before[0], "alice", &sealed).expect("parsed");
	assert!(!parsed.current, "a plain line is not current under the key");
	assert_eq!(saved(dir.path(), first, &sealed), Some(first));
	let after = lookup(dir.path());
	assert!(!after.is_empty());
	for line in after {
		use base64::Engine;
		let bytes = base64::engine::general_purpose::STANDARD
			.decode(&line)
			.expect("base64");
		sealed.open_owned(&bytes).expect("under the key");
	}
}
