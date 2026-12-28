//! The number of an app password: the digest of its hash while none is
//! stored, fixed at the sign-in rehash, moved by a rotation, and absent from
//! the file when it is zero.

use super::*;
use crate::directory_store::credential_reset::digest_mark;

fn credential(hash: &str) -> AppPassword {
	AppPassword {
		hash: hash.to_string(),
		..super::base::app_password("phone", "a-secret")
	}
}

#[test]
fn a_number_zero_entry_is_numbered_by_the_digest_of_its_hash() {
	let entry = credential("$argon2id$stub-one");
	assert_eq!(entry.number, 0);
	assert_eq!(entry.current_number(), digest_mark("$argon2id$stub-one"));
}

#[test]
fn the_sign_in_rehash_keeps_the_number() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut store = AppPasswordStore::open(dir.path()).expect("open");
	store
		.add("alice", credential("$argon2id$stub-one"))
		.expect("add");
	let before = store.for_account("alice")[0].current_number();
	store
		.rehash_and_commit(
			"alice",
			"phone",
			"$argon2id$stub-one",
			"$argon2id$stub-two".into(),
			|_| {},
		)
		.expect("rehash");
	let reopened = AppPasswordStore::open(dir.path()).expect("reopen");
	let after = &reopened.for_account("alice")[0];
	assert_eq!(after.hash, "$argon2id$stub-two");
	assert_eq!(after.current_number(), before);
	assert_eq!(after.number, before);
}

#[test]
fn a_rotation_moves_the_number() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut store = AppPasswordStore::open(dir.path()).expect("open");
	store
		.add("alice", credential("$argon2id$stub-one"))
		.expect("add");
	let before = store.for_account("alice")[0].current_number();
	store
		.rotate("alice", "phone", "$argon2id$stub-two".into())
		.expect("rotate");
	let after = store.for_account("alice")[0].current_number();
	assert_ne!(after, before);
	assert_eq!(after, digest_mark("$argon2id$stub-two"));
}

#[test]
fn an_entry_without_the_number_reads_as_zero_and_is_written_without_it() {
	let dir = tempfile::tempdir().expect("tempdir");
	let text = "[[accounts.alice.passwords]]\nlabel = \"phone\"\nhash = \"$argon2id$stub\"\n";
	std::fs::write(dir.path().join("app_passwords.toml"), text).expect("write");
	let mut store = AppPasswordStore::open(dir.path()).expect("open");
	assert_eq!(store.for_account("alice")[0].number, 0);
	store.rename("alice", "phone", "tablet").expect("rename");
	let written = std::fs::read_to_string(dir.path().join("app_passwords.toml")).expect("read");
	assert!(written.contains("tablet"), "{written}");
	assert!(!written.contains("number"), "{written}");
}
