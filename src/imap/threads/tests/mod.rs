use std::path::Path;

use uuid::Uuid;

use super::store::{self, Wait, forget_cache};
use super::upgrade::upgrade_at_most;
use super::{Threads, upgrade};
use crate::imap::mailbox::{self, Snapshot};
use crate::storage::MessageCrypto;

mod accounts;
mod admission;
mod delivery;
mod edges;
mod encryption;
mod joins;
mod keys;
mod listing;
mod memory;
mod pending;
mod protocols;
mod unreadable;
mod waits;
mod walk;

pub(super) fn message(id: &str, subject: &str, references: &str) -> Vec<u8> {
	let mut text = format!("From: a@example.org\r\nSubject: {subject}\r\n");
	if !id.is_empty() {
		text.push_str(&format!("Message-ID: <{id}@x>\r\n"));
	}
	if !references.is_empty() {
		text.push_str(&format!("References: {references}\r\n"));
	}
	text.push_str("\r\nbody\r\n");
	text.into_bytes()
}

pub(super) fn append(dir: &Path, raw: &[u8], crypto: &MessageCrypto) -> Uuid {
	mailbox::append(dir, "alice", "INBOX", &[], raw, crypto).expect("append")
}

/// The thread on disk, read as after a restart and without giving one.
pub(super) fn saved(dir: &Path, id: Uuid, crypto: &MessageCrypto) -> Option<Uuid> {
	forget_cache();
	store::with(dir, "alice", crypto, &Wait::default(), |store| {
		Ok(store.get(id))
	})
	.expect("threads")
}

pub(super) fn plain() -> (tempfile::TempDir, MessageCrypto) {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::create_dir_all(dir.path().join("accounts/alice")).expect("mkdir");
	(dir, MessageCrypto::disabled())
}

pub(super) fn file(dir: &Path, name: &str) -> std::path::PathBuf {
	dir.join("accounts/alice").join(name)
}

/// Hold the thread lock of alice until the file is dropped.
pub(super) fn hold_lock(dir: &Path) -> std::fs::File {
	let holder = std::fs::File::options()
		.create(true)
		.truncate(false)
		.write(true)
		.open(file(dir, ".threads_lock"))
		.expect("lock file");
	holder.lock().expect("lock");
	holder
}

/// As mail stored before threads were saved.
fn forget_threads(dir: &Path) {
	for name in [".threads", ".thread_keys"] {
		std::fs::remove_file(file(dir, name)).expect("remove");
	}
	forget_cache();
}

fn date(dir: &Path, id: Uuid, seconds: u64) {
	let path = file(dir, "new").join(format!("{id}.eml"));
	std::fs::File::options()
		.write(true)
		.open(path)
		.expect("message")
		.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(seconds))
		.expect("date");
}

#[test]
fn a_reply_joins_by_references_or_in_reply_to() {
	let (dir, crypto) = plain();
	let first = append(dir.path(), &message("1", "Plan", ""), &crypto);
	let by_references = append(dir.path(), &message("2", "Re: plan", "<1@x>"), &crypto);
	let by_in_reply_to = append(
		dir.path(),
		b"Subject: Re: Plan\r\nMessage-ID: <3@x>\r\nIn-Reply-To: <2@x>\r\n\r\nbody\r\n",
		&crypto,
	);
	for id in [first, by_references, by_in_reply_to] {
		assert_eq!(saved(dir.path(), id, &crypto), Some(first));
	}
}

#[test]
fn a_subject_alone_does_not_join_and_a_changed_subject_starts_a_thread() {
	let (dir, crypto) = plain();
	let first = append(dir.path(), &message("1", "Plan", ""), &crypto);
	let same_subject = append(dir.path(), &message("2", "Plan", ""), &crypto);
	let changed = append(dir.path(), &message("3", "Invoice", "<1@x>"), &crypto);
	assert_eq!(saved(dir.path(), first, &crypto), Some(first));
	assert_eq!(saved(dir.path(), same_subject, &crypto), Some(same_subject));
	assert_eq!(saved(dir.path(), changed, &crypto), Some(changed));
}

#[test]
fn a_late_message_linking_two_threads_moves_neither() {
	let (dir, crypto) = plain();
	let one = append(dir.path(), &message("1", "Plan", ""), &crypto);
	let two = append(dir.path(), &message("2", "Plan", ""), &crypto);
	let both = append(
		dir.path(),
		&message("3", "Re: Plan", "<2@x> <1@x>"),
		&crypto,
	);
	assert_eq!(saved(dir.path(), one, &crypto), Some(one));
	assert_eq!(saved(dir.path(), two, &crypto), Some(two));
	assert_eq!(saved(dir.path(), both, &crypto), Some(two));
}

#[test]
fn a_parent_that_arrives_after_its_replies_joins_them() {
	let (dir, crypto) = plain();
	let child = append(dir.path(), &message("2", "Re: Plan", "<1@x>"), &crypto);
	let sibling = append(dir.path(), &message("3", "Re: Plan", "<1@x>"), &crypto);
	let parent = append(dir.path(), &message("1", "Plan", ""), &crypto);
	for id in [child, sibling, parent] {
		assert_eq!(saved(dir.path(), id, &crypto), Some(child));
	}
}

#[test]
fn an_old_mailbox_gets_its_ids_once() {
	let (dir, crypto) = plain();
	let first = append(dir.path(), &message("1", "Plan", ""), &crypto);
	let reply = append(dir.path(), &message("2", "Re: Plan", "<1@x>"), &crypto);
	forget_threads(dir.path());
	let accounts = ["alice".to_string()];
	let stop = std::sync::atomic::AtomicBool::new(false);
	upgrade(dir.path(), &accounts, &crypto, &stop);
	let written = std::fs::read(file(dir.path(), ".threads")).expect("threads");
	forget_cache();
	upgrade(dir.path(), &accounts, &crypto, &stop);
	assert_eq!(
		std::fs::read(file(dir.path(), ".threads")).expect("threads"),
		written,
		"a second start changes nothing"
	);
	assert_eq!(saved(dir.path(), first, &crypto), Some(first));
	assert_eq!(saved(dir.path(), reply, &crypto), Some(first));
}

#[test]
fn an_interrupted_upgrade_goes_on_where_it_stopped() {
	let (dir, crypto) = plain();
	let first = append(dir.path(), &message("1", "Plan", ""), &crypto);
	let second = append(dir.path(), &message("2", "Re: Plan", "<1@x>"), &crypto);
	forget_threads(dir.path());
	let stop = std::sync::atomic::AtomicBool::new(false);
	upgrade_at_most(dir.path(), "alice", &crypto, 1, &stop).expect("upgrade");
	assert_eq!(saved(dir.path(), first, &crypto), Some(first));
	assert_eq!(saved(dir.path(), second, &crypto), None);
	// A line cut short by the interruption.
	let path = file(dir.path(), ".threads");
	let mut text = std::fs::read(&path).expect("read");
	text.extend_from_slice(b"0190-cut");
	std::fs::write(&path, text).expect("write");
	forget_cache();
	upgrade_at_most(dir.path(), "alice", &crypto, usize::MAX, &stop).expect("upgrade");
	assert_eq!(saved(dir.path(), first, &crypto), Some(first));
	assert_eq!(saved(dir.path(), second, &crypto), Some(first));
}

#[test]
fn the_upgrade_takes_parents_before_replies_whatever_their_dates() {
	let (dir, crypto) = plain();
	let in_reply_to = |id: &str, parent: &str| {
		format!("Subject: Re: Plan\r\nMessage-ID: <{id}@x>\r\nIn-Reply-To: <{parent}@x>\r\n\r\n")
			.into_bytes()
	};
	let root = append(dir.path(), &message("a", "Plan", ""), &crypto);
	let child = append(dir.path(), &in_reply_to("b", "a"), &crypto);
	let grandchild = append(dir.path(), &in_reply_to("c", "b"), &crypto);
	// The newest first: by date the parents come last.
	date(dir.path(), grandchild, 1_000);
	date(dir.path(), root, 3_000);
	date(dir.path(), child, 2_000);
	forget_threads(dir.path());
	let stop = std::sync::atomic::AtomicBool::new(false);
	upgrade(dir.path(), &["alice".to_string()], &crypto, &stop);
	for id in [root, child, grandchild] {
		assert_eq!(saved(dir.path(), id, &crypto), Some(root));
	}
}

#[test]
fn replies_appended_at_once_end_in_one_thread() {
	let (dir, crypto) = plain();
	let ids: Vec<Uuid> = std::thread::scope(|scope| {
		let workers: Vec<_> = (0..8)
			.map(|n| {
				let (dir, crypto) = (dir.path(), &crypto);
				scope.spawn(move || {
					append(
						dir,
						&message(&format!("r{n}"), "Re: Plan", "<root@x>"),
						crypto,
					)
				})
			})
			.collect();
		workers
			.into_iter()
			.map(|worker| worker.join().expect("worker"))
			.collect()
	});
	// A delivery that found the lock busy may leave its thread unsaved; the
	// next reader answers with it and saves it (mod.rs). Read as a client
	// does, over what the appends left.
	let threads = Threads::current(dir.path(), "alice", &crypto).expect("threads");
	let first = threads.of(ids[0]).expect("thread");
	for id in &ids {
		assert_eq!(threads.of(*id), Some(first));
	}
	for id in &ids {
		assert_eq!(saved(dir.path(), *id, &crypto), Some(first));
	}
}

#[test]
fn a_reader_saves_the_thread_it_answers() {
	let (dir, crypto) = plain();
	let id = append(dir.path(), &message("1", "Plan", ""), &crypto);
	forget_threads(dir.path());
	let threads = Threads::current(dir.path(), "alice", &crypto).expect("threads");
	assert_eq!(threads.of(id), Some(id));
	assert_eq!(saved(dir.path(), id, &crypto), Some(id));
}

#[test]
fn a_reader_fails_when_it_cannot_save() {
	let (dir, crypto) = plain();
	append(dir.path(), &message("1", "Plan", ""), &crypto);
	forget_threads(dir.path());
	std::fs::create_dir(file(dir.path(), ".threads")).expect("in the way");
	assert!(Threads::current(dir.path(), "alice", &crypto).is_err());
}

#[test]
fn a_message_that_cannot_be_read_gets_a_thread_of_its_own() {
	let (dir, crypto) = plain();
	let first = append(dir.path(), &message("1", "Plan", ""), &crypto);
	let damaged = append(dir.path(), &message("2", "Re: Plan", "<1@x>"), &crypto);
	let third = append(dir.path(), &message("3", "Re: Plan", "<1@x>"), &crypto);
	forget_threads(dir.path());
	let path = file(dir.path(), "new").join(format!("{damaged}.eml"));
	let original = std::fs::read(&path).expect("read");
	let sealed = MessageCrypto::for_test(&[7; 32])
		.encode(b"x")
		.expect("seal");
	std::fs::write(&path, sealed).expect("damage");
	upgrade(
		dir.path(),
		&["alice".to_string()],
		&crypto,
		&std::sync::atomic::AtomicBool::new(false),
	);
	assert_eq!(saved(dir.path(), first, &crypto), Some(first));
	assert_eq!(saved(dir.path(), damaged, &crypto), Some(damaged));
	assert_eq!(saved(dir.path(), third, &crypto), Some(first));
	// Readable again: the same thread, and replies to it find it.
	std::fs::write(&path, original).expect("repair");
	forget_cache();
	let reply = append(dir.path(), &message("4", "Re: Plan", "<2@x>"), &crypto);
	assert_eq!(saved(dir.path(), damaged, &crypto), Some(damaged));
	assert_eq!(saved(dir.path(), reply, &crypto), Some(damaged));
}

#[test]
fn an_archived_and_restored_message_keeps_its_thread() {
	let (dir, crypto) = plain();
	let first = append(dir.path(), &message("1", "Plan", ""), &crypto);
	let reply = append(dir.path(), &message("2", "Re: Plan", "<1@x>"), &crypto);
	let mut inbox = Snapshot::open_at(dir.path(), "alice", "INBOX", &crypto, 30, 0).expect("inbox");
	let uid = inbox
		.messages()
		.find(|m| m.id() == reply)
		.expect("reply")
		.uid;
	inbox.remove_uids(&[uid]).expect("archive");
	drop(inbox);
	// A busy lock does not stop the restore, nor lose the thread.
	let holder = hold_lock(dir.path());
	crate::imap::archive::restore(dir.path(), "alice", reply, &crypto).expect("restore");
	drop(holder);
	let inbox = Snapshot::open(dir.path(), "alice", "INBOX", &crypto).expect("inbox");
	let restored = inbox
		.messages()
		.map(|m| m.id())
		.find(|id| *id != first)
		.expect("restored");
	assert_ne!(restored, reply);
	assert_eq!(saved(dir.path(), restored, &crypto), Some(first));
}

#[test]
fn a_pass_that_is_stopped_saves_nothing_and_finishes_nothing() {
	let (dir, crypto) = plain();
	let first = append(dir.path(), &message("1", "Plan", ""), &crypto);
	forget_threads(dir.path());
	let stop = std::sync::atomic::AtomicBool::new(true);
	upgrade(dir.path(), &["alice".to_string()], &crypto, &stop);
	assert_eq!(
		saved(dir.path(), first, &crypto),
		None,
		"a stopped pass saved a thread"
	);
	assert!(
		!dir.path().join("threads-upgraded").exists(),
		"a stopped pass marked its account finished"
	);
}

#[test]
fn an_account_a_pass_finished_is_not_read_again_by_the_next_start() {
	let (dir, crypto) = plain();
	let first = append(dir.path(), &message("1", "Plan", ""), &crypto);
	forget_threads(dir.path());
	let stop = std::sync::atomic::AtomicBool::new(false);
	upgrade(dir.path(), &["alice".to_string()], &crypto, &stop);
	assert_eq!(saved(dir.path(), first, &crypto), Some(first));
	// Forget the threads again: a finished account is not read, so they stay forgotten.
	forget_threads(dir.path());
	upgrade(dir.path(), &["alice".to_string()], &crypto, &stop);
	assert_eq!(
		saved(dir.path(), first, &crypto),
		None,
		"a finished account was read again"
	);
}
