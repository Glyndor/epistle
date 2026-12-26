//! A command that changes more than FLAG_SYNC_EACH_MAX messages stages their
//! flag sidecars and syncs the mailbox once; a command of fewer syncs each one.

use super::*;
use crate::imap::snapshot::FlagUpdate;
use crate::storage::MessageCrypto;
use crate::util::path_component::{MessageExt, StateFile, message_file, state_file};

fn body(n: usize) -> Vec<u8> {
	format!("Subject: m{n}\r\n\r\nbody\r\n").into_bytes()
}

/// Lay out `count` messages in INBOX directly on disk, each with its UID
/// already assigned, so that opening the mailbox writes nothing.
fn plain_inbox(dir: &std::path::Path, count: u32) {
	let account = mailbox_dir(dir, "alice", "INBOX").expect("mailbox dir");
	std::fs::create_dir_all(&account).expect("mkdir");
	for number in 1..=count {
		let id = Uuid::now_v7();
		std::fs::write(
			message_file(&account, id, MessageExt::Eml).expect("message"),
			body(number as usize),
		)
		.expect("message");
		std::fs::write(
			message_file(&account, id, MessageExt::Uid).expect("uid"),
			number.to_string(),
		)
		.expect("uid sidecar");
	}
	std::fs::write(
		state_file(&account, StateFile::UidNext).expect("counter"),
		count.to_string(),
	)
	.expect("counter");
}

/// Mark the first `count` messages of INBOX `\Seen` in one batch, as one
/// command over them does.
fn store_seen(dir: &std::path::Path, count: u32) {
	let mut snapshot =
		Snapshot::open(dir, "alice", "INBOX", &MessageCrypto::disabled()).expect("snapshot");
	snapshot.begin_flag_batch().expect("begin");
	for sequence in 1..=count {
		snapshot
			.update_flags(sequence, None, |_| vec![Flag::Seen])
			.expect("store");
	}
	snapshot.end_flag_batch().expect("end");
}

/// How many messages of INBOX, as the disk holds them now, are `\Seen`.
fn seen_count(dir: &std::path::Path) -> usize {
	let snapshot =
		Snapshot::open(dir, "alice", "INBOX", &MessageCrypto::disabled()).expect("snapshot");
	snapshot
		.messages()
		.filter(|message| message.flags.contains(&Flag::Seen))
		.count()
}

#[cfg(target_os = "linux")]
fn syncfs_calls() -> u32 {
	crate::imap::flags::SYNCFS_CALLS.with(|calls| calls.get())
}

#[cfg(target_os = "linux")]
#[test]
fn a_command_over_seventeen_messages_syncs_the_mailbox_once() {
	let dir = tempfile::tempdir().expect("tempdir");
	plain_inbox(dir.path(), 17);
	let before = syncfs_calls();
	store_seen(dir.path(), 17);
	assert_eq!(syncfs_calls() - before, 1, "one sync for the whole command");
	assert_eq!(seen_count(dir.path()), 17);
}

#[cfg(target_os = "linux")]
#[test]
fn a_command_over_a_thousand_messages_syncs_the_mailbox_once() {
	let dir = tempfile::tempdir().expect("tempdir");
	plain_inbox(dir.path(), 1000);
	let before = syncfs_calls();
	store_seen(dir.path(), 1000);
	assert_eq!(syncfs_calls() - before, 1, "one sync for the whole command");
	assert_eq!(seen_count(dir.path()), 1000);
}

#[test]
#[cfg(target_os = "linux")]
fn a_command_over_a_thousand_messages_makes_a_fixed_number_of_syncs() {
	// Each message's mod-sequence stamp and counter are written without a sync
	// of their own, so the syncs do not grow with the messages: the batch's
	// flag sidecars and stamps are synced by its one commit.
	let dir = tempfile::tempdir().expect("tempdir");
	plain_inbox(dir.path(), 1000);
	let mut snapshot =
		Snapshot::open(dir.path(), "alice", "INBOX", &MessageCrypto::disabled()).expect("snapshot");
	let before = crate::util::fs_walk::rooted_write::sync_calls();
	snapshot.begin_flag_batch().expect("begin");
	for sequence in 1..=1000 {
		snapshot
			.update_flags(sequence, None, |_| vec![Flag::Seen])
			.expect("store");
	}
	snapshot.end_flag_batch().expect("end");
	let syncs = crate::util::fs_walk::rooted_write::sync_calls() - before;
	assert!(
		syncs <= 2,
		"{syncs} syncs for 1,000 messages; a per-message sync would make 4,000"
	);
	assert_eq!(seen_count(dir.path()), 1000);
}

#[test]
fn an_empty_flags_sidecar_keeps_its_message_in_the_mailbox() {
	let dir = tempfile::tempdir().expect("tempdir");
	let crypto = MessageCrypto::disabled();
	let id = append(
		dir.path(),
		"alice",
		"INBOX",
		&[Flag::Seen],
		&body(0),
		&crypto,
	)
	.expect("append");
	let account = mailbox_dir(dir.path(), "alice", "INBOX").expect("mailbox dir");
	std::fs::write(
		message_file(&account, id, MessageExt::Flags).expect("sidecar"),
		b"",
	)
	.expect("empty sidecar");
	let snapshot = Snapshot::open(dir.path(), "alice", "INBOX", &crypto).expect("snapshot");
	let message = snapshot
		.messages()
		.find(|message| message.id() == id)
		.expect("the message is still in the mailbox");
	assert!(message.flags.is_empty());
}

#[test]
fn a_second_batch_is_refused_while_the_first_is_open_and_the_first_keeps_its_change() {
	let dir = tempfile::tempdir().expect("tempdir");
	plain_inbox(dir.path(), 3);
	let mut snapshot =
		Snapshot::open(dir.path(), "alice", "INBOX", &MessageCrypto::disabled()).expect("snapshot");
	snapshot.begin_flag_batch().expect("begin");
	snapshot
		.update_flags(1, None, |_| vec![Flag::Seen])
		.expect("store");
	assert!(
		snapshot.begin_flag_batch().is_err(),
		"a second batch is refused"
	);
	snapshot.end_flag_batch().expect("end");
	assert_eq!(
		seen_count(dir.path()),
		1,
		"the first batch's change is kept"
	);
}

#[test]
fn a_message_changed_twice_in_one_batch_ends_with_the_second_change() {
	let dir = tempfile::tempdir().expect("tempdir");
	plain_inbox(dir.path(), 3);
	let mut snapshot =
		Snapshot::open(dir.path(), "alice", "INBOX", &MessageCrypto::disabled()).expect("snapshot");
	snapshot.begin_flag_batch().expect("begin");
	snapshot
		.update_flags(1, None, |_| vec![Flag::Seen])
		.expect("first change");
	let second = snapshot.update_flags(1, None, |current| {
		current
			.iter()
			.filter(|flag| **flag != Flag::Seen)
			.cloned()
			.collect()
	});
	assert!(
		matches!(second, Ok(FlagUpdate::Stored { changed: true })),
		"the second change sees the first one"
	);
	snapshot.end_flag_batch().expect("end");
	assert_eq!(seen_count(dir.path()), 0);
}

#[test]
fn a_batch_whose_tenth_change_fails_keeps_the_nine_before_it() {
	let dir = tempfile::tempdir().expect("tempdir");
	plain_inbox(dir.path(), 17);
	let account = mailbox_dir(dir.path(), "alice", "INBOX").expect("mailbox dir");
	let id = Snapshot::open(dir.path(), "alice", "INBOX", &MessageCrypto::disabled())
		.expect("snapshot")
		.by_sequence(10)
		.expect("message 10")
		.id();
	let sidecar = message_file(&account, id, MessageExt::Flags).expect("sidecar");
	std::fs::write(&sidecar, "[]").expect("sidecar");
	use std::os::unix::fs::PermissionsExt;
	std::fs::set_permissions(&sidecar, std::fs::Permissions::from_mode(0o000)).expect("chmod");
	if std::fs::read(&sidecar).is_ok() {
		// Running as root: the mode does not stop the read.
		std::fs::set_permissions(&sidecar, std::fs::Permissions::from_mode(0o644))
			.expect("restore");
		return;
	}
	let mut snapshot =
		Snapshot::open(dir.path(), "alice", "INBOX", &MessageCrypto::disabled()).expect("snapshot");
	snapshot.begin_flag_batch().expect("begin");
	for sequence in 1..=9 {
		snapshot
			.update_flags(sequence, None, |_| vec![Flag::Seen])
			.expect("store");
	}
	assert!(
		snapshot
			.update_flags(10, None, |_| vec![Flag::Seen])
			.is_err(),
		"an unreadable sidecar is an error"
	);
	let closed = snapshot.end_flag_batch();
	std::fs::set_permissions(&sidecar, std::fs::Permissions::from_mode(0o644)).expect("restore");
	closed.expect("the batch closes");
	assert_eq!(
		seen_count(dir.path()),
		9,
		"the nine changes before the failure are kept"
	);
}

#[test]
fn store_flags_judges_the_change_against_the_flags_on_disk() {
	let dir = tempfile::tempdir().expect("tempdir");
	plain_inbox(dir.path(), 1);
	let mut stale =
		Snapshot::open(dir.path(), "alice", "INBOX", &MessageCrypto::disabled()).expect("snapshot");
	let mut other =
		Snapshot::open(dir.path(), "alice", "INBOX", &MessageCrypto::disabled()).expect("snapshot");
	other
		.store_flags(1, vec![Flag::Seen])
		.expect("other session");
	stale.store_flags(1, Vec::new()).expect("clear");
	assert_eq!(seen_count(dir.path()), 0, "the clear reaches the disk");
}

#[test]
fn an_unchanged_since_equal_to_the_disk_modseq_still_applies_the_change() {
	let dir = tempfile::tempdir().expect("tempdir");
	plain_inbox(dir.path(), 1);
	let mut other =
		Snapshot::open(dir.path(), "alice", "INBOX", &MessageCrypto::disabled()).expect("snapshot");
	other
		.store_flags(1, vec![Flag::Seen])
		.expect("other session");
	let mut snapshot =
		Snapshot::open(dir.path(), "alice", "INBOX", &MessageCrypto::disabled()).expect("snapshot");
	let modseq = snapshot.by_sequence(1).expect("message").modseq;
	let applied = snapshot.update_flags(1, Some(modseq), |_| vec![Flag::Flagged]);
	assert!(matches!(applied, Ok(FlagUpdate::Stored { changed: true })));
}

/// The wait for the mailbox lock is not made on the runtime's only worker: a
/// task spawned meanwhile still runs.
#[test]
fn the_wait_for_the_mailbox_lock_hands_the_runtime_worker_over() {
	for batched in [true, false] {
		let dir = tempfile::tempdir().expect("tempdir");
		plain_inbox(dir.path(), 1);
		let mut snapshot = Snapshot::open(dir.path(), "alice", "INBOX", &MessageCrypto::disabled())
			.expect("snapshot");
		let inbox = mailbox_dir(dir.path(), "alice", "INBOX").expect("mailbox dir");
		let held = crate::imap::modseq::lock(dir.path(), &inbox).expect("lock");
		let runtime = tokio::runtime::Builder::new_multi_thread()
			.worker_threads(1)
			.build()
			.expect("runtime");
		let (entering, entered) = std::sync::mpsc::channel();
		let waiting = runtime.spawn(async move {
			entering.send(()).expect("test");
			match batched {
				true => snapshot.begin_flag_batch().expect("begin"),
				false => drop(snapshot.update_flags(1, None, |_| vec![Flag::Seen])),
			}
		});
		entered.recv().expect("the task runs");
		// Time for it to reach the lock, which nothing tells from outside.
		std::thread::sleep(std::time::Duration::from_millis(200));
		let (ran, other) = std::sync::mpsc::channel();
		runtime.spawn(async move { ran.send(()) });

		let answered = other.recv_timeout(std::time::Duration::from_secs(5));

		drop(held);
		runtime.block_on(waiting).expect("the change is made");
		assert!(answered.is_ok(), "the worker was held (batched: {batched})");
	}
}
