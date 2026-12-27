//! Sequence numbers reported when messages leave a snapshot. Each one is
//! valid at the moment it is sent, so removing an earlier message renumbers
//! every later one.

use super::*;
use crate::storage::MessageCrypto;

fn deliver(dir: &Path, account: &str, body: &[u8]) -> Uuid {
	let new_dir = dir.join("accounts").join(account).join("new");
	std::fs::create_dir_all(&new_dir).expect("create dirs");
	let id = Uuid::now_v7();
	std::fs::write(new_dir.join(format!("{id}.eml")), body).expect("write");
	id
}

/// A mailbox of five messages, uids 1 to 5, in delivery order.
fn five_messages(dir: &Path) -> Snapshot {
	for body in [b"a\r\n", b"b\r\n", b"c\r\n", b"d\r\n", b"e\r\n"] {
		deliver(dir, "alice", body);
	}
	Snapshot::open(dir, "alice", "INBOX", &MessageCrypto::disabled()).expect("snapshot")
}

fn bodies(snapshot: &Snapshot) -> Vec<Vec<u8>> {
	snapshot
		.messages()
		.map(|message| snapshot.read(message).expect("read"))
		.collect()
}

#[test]
fn expunge_uids_reports_renumbered_sequences_and_keeps_the_rest_in_order() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut snapshot = five_messages(dir.path());
	for sequence in [2, 4, 5] {
		snapshot
			.store_flags(sequence, vec![Flag::Deleted])
			.expect("store");
	}
	let expunged = snapshot.expunge_uids(&[2, 5]).expect("expunge uids");
	assert_eq!(expunged, vec![2, 4], "uids 2 and 5 sat at 2 and (after) 4");
	assert_eq!(
		bodies(&snapshot),
		vec![b"a\r\n".to_vec(), b"c\r\n".to_vec(), b"d\r\n".to_vec()]
	);
	let uids: Vec<u32> = snapshot.messages().map(|m| m.uid).collect();
	assert_eq!(uids, vec![1, 3, 4], "uid 4 stays, it was never selected");
}

#[test]
fn remove_uids_ignores_the_deleted_flag_and_reports_increasing_sequences() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut snapshot = five_messages(dir.path());
	let removed = snapshot.remove_uids(&[1, 2, 4]).expect("remove uids");
	assert_eq!(removed, vec![1, 1, 2], "each sequence is valid when sent");
	assert_eq!(
		bodies(&snapshot),
		vec![b"c\r\n".to_vec(), b"e\r\n".to_vec()]
	);
	let reopened =
		Snapshot::open(dir.path(), "alice", "INBOX", &MessageCrypto::disabled()).expect("snapshot");
	assert_eq!(reopened.len(), 2, "the removed files are gone from disk");
}

#[test]
fn remove_uids_with_no_match_changes_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut snapshot = five_messages(dir.path());
	let removed = snapshot.remove_uids(&[99]).expect("remove uids");
	assert!(removed.is_empty());
	assert_eq!(snapshot.len(), 5);
}

#[test]
fn remove_at_drops_exactly_the_message_at_that_sequence() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut snapshot = five_messages(dir.path());
	snapshot.remove_at(3).expect("remove");
	assert_eq!(
		bodies(&snapshot),
		vec![
			b"a\r\n".to_vec(),
			b"b\r\n".to_vec(),
			b"d\r\n".to_vec(),
			b"e\r\n".to_vec()
		]
	);
	assert!(
		snapshot.remove_at(5).is_err(),
		"sequence 5 no longer exists"
	);
	assert!(snapshot.remove_at(0).is_err(), "sequences start at 1");
	assert_eq!(snapshot.len(), 4);
}

/// An expunge in a folder is logged for `VANISHED (EARLIER)` exactly like one
/// in INBOX: the folder's log path is not mistaken for an account path.
#[test]
fn expunge_in_a_folder_logs_vanished_uids() {
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), "alice", b"inbox\r\n");
	create(dir.path(), "alice", "Work").expect("create folder");
	let crypto = MessageCrypto::disabled();
	append(dir.path(), "alice", "Work", &[], b"one\r\n", &crypto).expect("append");
	let mut snapshot = Snapshot::open(dir.path(), "alice", "Work", &crypto).expect("snapshot");
	snapshot.store_flags(1, vec![Flag::Deleted]).expect("store");
	let base = snapshot.highest_modseq();
	snapshot.expunge().expect("expunge");
	let folder_dir = mailbox_dir(dir.path(), "alice", "Work").expect("folder dir");
	assert_eq!(
		crate::imap::vanished::since(dir.path(), &folder_dir, base),
		vec![1],
		"the folder expunge must be in the folder's vanished log"
	);
}

/// Deleting a mailbox destroys its messages for JMAP as well as the mailbox.
#[test]
fn deleting_a_mailbox_records_its_messages_as_destroyed() {
	use crate::imap::changelog::Change;
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), "alice", b"inbox\r\n");
	create(dir.path(), "alice", "Old").expect("create folder");
	let crypto = MessageCrypto::disabled();
	let id = append(dir.path(), "alice", "Old", &[], b"one\r\n", &crypto).expect("append");
	let root = dir.path().join("accounts").join("alice");
	let before = crate::imap::changelog::current(&root).expect("current");
	delete(dir.path(), "alice", "Old", 0).expect("delete");
	let (_, entries) =
		crate::imap::changelog::since(&root, before.epoch, before.current).expect("since");
	let changes: Vec<Change> = entries.into_iter().map(|e| e.change).collect();
	assert_eq!(
		changes,
		vec![
			Change::email(crate::imap::changelog::Op::Destroyed, id),
			Change::mailbox(crate::imap::changelog::Op::Destroyed, "Old"),
		]
	);
}

/// An expunge removes a message only while the disk still flags it \Deleted.
/// A message another session undeleted stays, with the flags this session
/// holds for it; a message still \Deleted on disk is removed as before.
#[test]
fn expunge_keeps_a_message_another_session_undeleted() {
	let dir = tempfile::tempdir().expect("tempdir");
	let first = deliver(dir.path(), "alice", b"one\r\n");
	let second = deliver(dir.path(), "alice", b"two\r\n");
	let open = || {
		Snapshot::open(dir.path(), "alice", "INBOX", &MessageCrypto::disabled()).expect("snapshot")
	};
	let mut marking = open();
	marking.store_flags(1, vec![Flag::Deleted]).expect("mark");
	marking.store_flags(2, vec![Flag::Deleted]).expect("mark");

	// This session reads both as \Deleted; another session then undeletes the
	// first message before this one expunges.
	let mut stale = open();
	let mut undeleting = open();
	undeleting.store_flags(1, Vec::new()).expect("undelete");

	let expunged = stale.expunge().expect("expunge");
	assert_eq!(
		expunged,
		vec![2],
		"only the message still \\Deleted is removed"
	);
	let new_dir = dir.path().join("accounts").join("alice").join("new");
	assert!(
		new_dir.join(format!("{first}.eml")).exists(),
		"the undeleted message must survive the expunge"
	);
	assert!(!new_dir.join(format!("{second}.eml")).exists());
	// The client was told \Deleted for the kept message, and the next refresh
	// compares this snapshot with a fresh one: it must still hold \Deleted, so
	// the difference to the disk, which holds none, is reported as a FETCH.
	assert_eq!(
		stale.by_sequence(1).expect("kept").flags,
		vec![Flag::Deleted],
		"the kept message keeps the flags the client was told"
	);
	let fresh = open();
	assert!(
		fresh.by_sequence(1).expect("kept").flags.is_empty(),
		"the disk no longer flags the kept message"
	);
}

#[test]
fn an_expunge_removes_the_modseq_sidecar_with_the_message() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = deliver(dir.path(), "alice", b"a\r\n");
	let mut snapshot =
		Snapshot::open(dir.path(), "alice", "INBOX", &MessageCrypto::disabled()).expect("snapshot");
	snapshot
		.store_flags(1, vec![Flag::Seen, Flag::Deleted])
		.expect("store");
	snapshot.expunge().expect("expunge");

	let new_dir = dir.path().join("accounts").join("alice").join("new");
	let leftover: Vec<String> = std::fs::read_dir(new_dir)
		.expect("read")
		.flatten()
		.map(|entry| entry.file_name().to_string_lossy().into_owned())
		.filter(|name| name.starts_with(&id.to_string()))
		.collect();
	assert!(leftover.is_empty(), "{leftover:?}");
}

#[test]
fn a_message_whose_file_cannot_be_removed_stays_in_the_snapshot() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = deliver(dir.path(), "alice", b"a\r\n");
	let mut snapshot =
		Snapshot::open(dir.path(), "alice", "INBOX", &MessageCrypto::disabled()).expect("snapshot");
	// A directory cannot be unlinked as a file, whoever runs the test.
	let eml = dir
		.path()
		.join("accounts")
		.join("alice")
		.join("new")
		.join(format!("{id}.eml"));
	std::fs::remove_file(&eml).expect("remove");
	std::fs::create_dir(&eml).expect("directory in the file's place");
	let uid = snapshot.messages().next().expect("message").uid;

	assert!(
		snapshot.remove_uids_unarchived(&[uid]).is_err(),
		"a removal that cannot delete the file is not reported as done"
	);
	assert_eq!(snapshot.len(), 1, "the message is still in the snapshot");
}

#[test]
fn an_unreadable_flags_sidecar_keeps_only_its_own_message() {
	let dir = tempfile::tempdir().expect("tempdir");
	let first = deliver(dir.path(), "alice", b"one\r\n");
	let second = deliver(dir.path(), "alice", b"two\r\n");
	let open = || {
		Snapshot::open(dir.path(), "alice", "INBOX", &MessageCrypto::disabled()).expect("snapshot")
	};
	let mut marking = open();
	marking.store_flags(1, vec![Flag::Deleted]).expect("mark");
	marking.store_flags(2, vec![Flag::Deleted]).expect("mark");

	// This snapshot reads both as \Deleted. Then the sidecar of the second
	// message cannot be read, as it cannot when a directory stands at its name.
	let mut stale = open();
	let new_dir = dir.path().join("accounts").join("alice").join("new");
	let sidecar = new_dir.join(format!("{second}.flags"));
	std::fs::remove_file(&sidecar).expect("remove");
	std::fs::create_dir(&sidecar).expect("directory in the sidecar's place");

	let expunged = stale.expunge().expect("expunge");
	assert_eq!(
		expunged,
		vec![1],
		"the readable \\Deleted message is removed"
	);
	assert!(!new_dir.join(format!("{first}.eml")).exists());
	assert!(
		new_dir.join(format!("{second}.eml")).exists(),
		"the message whose sidecar cannot be read stays"
	);
	assert_eq!(open().len(), 1);
}

#[test]
fn a_message_the_retention_copy_cannot_take_stays_in_the_snapshot_and_is_not_announced() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = deliver(dir.path(), "alice", b"Subject: keep\r\n\r\nbody\r\n");
	// The archive directory is a file, so the copy cannot be written.
	let account = dir.path().join("accounts").join("alice");
	std::fs::write(account.join(".archive"), b"in the way").expect("in the way");
	let now = 1_000_000;
	let mut snapshot = Snapshot::open_at(
		dir.path(),
		"alice",
		"INBOX",
		&MessageCrypto::disabled(),
		30,
		now,
	)
	.expect("snapshot");
	snapshot
		.store_flags(1, vec![Flag::Deleted])
		.expect("mark deleted");
	assert!(snapshot.expunge().is_err(), "the failed copy is an error");
	assert_eq!(snapshot.len(), 1, "the message stays in the snapshot");
	let eml = account.join("new").join(format!("{id}.eml"));
	assert!(eml.is_file(), "the file stays where it was");
}
