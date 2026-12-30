//! A mailbox directory replaced by a link out of the data directory is never
//! written through: the counter, the stamps and the lock stay inside.

use super::super::{lock, lock_unless_busy, next_counter, write_message};
use crate::imap::mailbox::Snapshot;
use crate::util::fs_walk::rooted_write::Durability;
use std::io::ErrorKind;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use uuid::Uuid;

/// A data directory whose mailbox directory is a link to a directory outside.
fn linked() -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf) {
	let guard = tempfile::tempdir().expect("tempdir");
	let root = guard.path().join("data");
	let outside = guard.path().join("outside");
	std::fs::create_dir_all(&root).expect("mkdir root");
	std::fs::create_dir(&outside).expect("mkdir outside");
	let mailbox = root.join("box");
	symlink(&outside, &mailbox).expect("symlink");
	(guard, root, mailbox, outside)
}

#[test]
fn the_counter_a_stamp_and_the_lock_are_refused_through_a_link_out_of_the_root() {
	let (_guard, root, mailbox, outside) = linked();
	let error = next_counter(&root, &mailbox).expect_err("counter");
	assert_eq!(error.kind(), ErrorKind::InvalidInput);
	let error =
		write_message(&root, &mailbox, Uuid::now_v7(), 5, Durability::Each).expect_err("stamp");
	assert_eq!(error.kind(), ErrorKind::InvalidInput);
	let error = lock(&root, &mailbox).expect_err("lock");
	assert_eq!(error.kind(), ErrorKind::InvalidInput);
	assert_eq!(std::fs::read_dir(&outside).expect("read_dir").count(), 0);
}

#[test]
fn a_reader_is_refused_a_lock_file_that_is_a_link_out_of_the_root() {
	let guard = tempfile::tempdir().expect("tempdir");
	let root = guard.path().join("data");
	let outside = guard.path().join("outside");
	let mailbox = crate::imap::mailbox::mailbox_dir(&root, "alice", "INBOX").expect("mailbox name");
	std::fs::create_dir_all(&mailbox).expect("mkdir mailbox");
	std::fs::write(&outside, b"").expect("write outside");
	symlink(&outside, mailbox.join(".modseq_lock")).expect("symlink");

	let refused = lock_unless_busy(&root, &mailbox).expect_err("no unlocked read");
	assert_ne!(refused.kind(), ErrorKind::NotFound);
	let crypto = crate::storage::MessageCrypto::disabled();
	assert!(Snapshot::open(&root, "alice", "INBOX", &crypto).is_err());
}

#[test]
fn a_reader_goes_on_without_the_lock_when_there_is_no_folder() {
	let guard = tempfile::tempdir().expect("tempdir");
	let missing = guard.path().join("never");
	assert!(matches!(lock_unless_busy(guard.path(), &missing), Ok(None)));
}
