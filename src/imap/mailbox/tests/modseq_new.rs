//! A message that is added to a mailbox gets the next mod-sequence of that
//! mailbox, so a client that asks CHANGEDSINCE sees it as changed.

use super::*;
use crate::imap::modseq::publish_new;
use crate::storage::MessageCrypto;
use crate::util::path_component::{MessageExt, StateFile, message_file, state_file};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Duration;

fn body(n: usize) -> Vec<u8> {
	format!("Subject: m{n}\r\n\r\nbody\r\n").into_bytes()
}

/// The mod-sequence the snapshot of INBOX reports for message `id`.
fn modseq_of(dir: &std::path::Path, id: Uuid) -> u64 {
	let snapshot =
		Snapshot::open(dir, "alice", "INBOX", &MessageCrypto::disabled()).expect("snapshot");
	snapshot
		.messages()
		.find(|message| message.id() == id)
		.expect("the message is in INBOX")
		.modseq
}

#[test]
fn an_appended_message_gets_a_mod_sequence_above_the_default() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = append(
		dir.path(),
		"alice",
		"INBOX",
		&[],
		&body(0),
		&MessageCrypto::disabled(),
	)
	.expect("append");
	assert!(
		modseq_of(dir.path(), id) > 1,
		"an appended message is newer than 1"
	);
}

#[test]
fn a_message_added_later_is_the_only_one_changedsince_reports() {
	let dir = tempfile::tempdir().expect("tempdir");
	let crypto = MessageCrypto::disabled();
	let first = append(dir.path(), "alice", "INBOX", &[], &body(0), &crypto).expect("first");
	let seen = modseq_of(dir.path(), first);
	let second = append(dir.path(), "alice", "INBOX", &[], &body(1), &crypto).expect("second");
	assert!(modseq_of(dir.path(), second) > seen);
	let snapshot = Snapshot::open(dir.path(), "alice", "INBOX", &crypto).expect("snapshot");
	let changed: Vec<Uuid> = snapshot
		.messages()
		.filter(|message| message.modseq > seen)
		.map(|message| message.id())
		.collect();
	assert_eq!(changed, vec![second]);
}

#[test]
fn a_message_added_through_the_shared_writer_gets_a_mod_sequence() {
	let dir = tempfile::tempdir().expect("tempdir");
	let crypto = MessageCrypto::disabled();
	let (id, _) = append_filed_unsynced(
		dir.path(),
		"alice",
		"INBOX",
		&[],
		Arrival {
			date: None,
			filing: Filing::Delivered,
		},
		&body(0),
		&crypto,
	)
	.expect("stored");
	sync_mailbox(dir.path(), "alice", "INBOX").expect("sync");
	assert!(modseq_of(dir.path(), id) > 1);
}

#[test]
fn a_mailbox_without_a_counter_reads_its_messages_as_before() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = append(
		dir.path(),
		"alice",
		"INBOX",
		&[],
		&body(0),
		&MessageCrypto::disabled(),
	)
	.expect("append");
	let account_dir = mailbox_dir(dir.path(), "alice", "INBOX").expect("mailbox dir");
	std::fs::remove_file(message_file(&account_dir, id, MessageExt::Modseq).expect("stamp"))
		.expect("remove the stamp");
	std::fs::remove_file(state_file(&account_dir, StateFile::ModseqCounter).expect("counter"))
		.expect("remove the counter");
	assert_eq!(modseq_of(dir.path(), id), 1);
}

#[test]
fn a_copy_is_changedsince_the_message_it_copies_was_last_seen() {
	// COPY stores each copy with append_filed_unsynced and syncs the mailbox
	// once, as MOVE does too.
	let dir = tempfile::tempdir().expect("tempdir");
	let crypto = MessageCrypto::disabled();
	let source = append(dir.path(), "alice", "INBOX", &[], &body(0), &crypto).expect("source");
	let seen = modseq_of(dir.path(), source);
	let (copy, _) = append_filed_unsynced(
		dir.path(),
		"alice",
		"INBOX",
		&[],
		Arrival {
			date: None,
			filing: Filing::CopyOf(source),
		},
		&body(0),
		&crypto,
	)
	.expect("copy");
	sync_mailbox(dir.path(), "alice", "INBOX").expect("sync");
	assert!(
		modseq_of(dir.path(), copy) > seen,
		"a copy is newer than the message it copies"
	);
}

#[test]
fn a_message_added_through_append_filed_is_changedsince_the_last_seen() {
	// The JMAP import and create add their messages through append_filed, and
	// so does the restore from the archive, with the source as its thread.
	let dir = tempfile::tempdir().expect("tempdir");
	let crypto = MessageCrypto::disabled();
	let first = append(dir.path(), "alice", "INBOX", &[], &body(0), &crypto).expect("first");
	let seen = modseq_of(dir.path(), first);
	let (imported, _) = append_filed(
		dir.path(),
		"alice",
		"INBOX",
		&[Flag::Seen],
		Arrival {
			date: None,
			filing: Filing::Delivered,
		},
		&body(1),
		&crypto,
	)
	.expect("import");
	assert!(
		modseq_of(dir.path(), imported) > seen,
		"an imported message is newer than the last seen"
	);
	let (restored, _) = append_filed(
		dir.path(),
		"alice",
		"INBOX",
		&[],
		Arrival {
			date: None,
			filing: Filing::CopyOf(first),
		},
		&body(2),
		&crypto,
	)
	.expect("restore");
	assert!(
		modseq_of(dir.path(), restored) > modseq_of(dir.path(), imported),
		"a restored message is newer than the one before it"
	);
}

#[test]
fn two_new_messages_published_at_once_are_renamed_in_the_order_they_were_numbered() {
	// The first message keeps the mailbox lock while it is stamped and renamed.
	// The second one is numbered after it, and its rename waits for the first.
	let dir = tempfile::tempdir().expect("tempdir");
	let root = dir.path().to_path_buf();
	let (first, second) = (Uuid::now_v7(), Uuid::now_v7());
	let first_renamed = Arc::new(AtomicBool::new(false));
	let (stamped, stamped_rx) = mpsc::channel();
	let (root_first, flag) = (root.clone(), first_renamed.clone());
	let earlier = std::thread::spawn(move || {
		publish_new(&root_first, &root_first, first, || {
			stamped.send(()).expect("signal");
			std::thread::sleep(Duration::from_millis(300));
			flag.store(true, Ordering::SeqCst);
			Ok(())
		})
	});
	stamped_rx.recv().expect("the first message is stamped");
	let (root_second, flag) = (root.clone(), first_renamed.clone());
	let later = std::thread::spawn(move || -> std::io::Result<bool> {
		let mut first_was_renamed = false;
		publish_new(&root_second, &root_second, second, || {
			first_was_renamed = flag.load(Ordering::SeqCst);
			Ok(())
		})?;
		Ok(first_was_renamed)
	});
	let first_was_renamed_before_second = later.join().expect("later thread").expect("publish");
	earlier.join().expect("earlier thread").expect("publish");
	assert!(
		first_was_renamed_before_second,
		"the second message was renamed before the first one was"
	);
	assert!(
		crate::imap::modseq::read_message(&root, &root, second)
			> crate::imap::modseq::read_message(&root, &root, first),
		"the later message has the higher mod-sequence"
	);
}

#[test]
fn a_failed_publish_removes_its_stamp_and_the_next_message_is_numbered_above_it() {
	let dir = tempfile::tempdir().expect("tempdir");
	let root = dir.path();
	let failed = Uuid::now_v7();
	publish_new(root, root, failed, || {
		Err(std::io::Error::other("publish failed"))
	})
	.expect_err("the publish fails");
	let stamp = message_file(root, failed, MessageExt::Modseq).expect("stamp path");
	assert!(
		!stamp.exists(),
		"the stamp of a message that was not published is removed"
	);
	let next = Uuid::now_v7();
	publish_new(root, root, next, || Ok(())).expect("publish");
	assert!(
		crate::imap::modseq::read_message(root, root, next) > 2,
		"the failed number is not handed out again"
	);
}
