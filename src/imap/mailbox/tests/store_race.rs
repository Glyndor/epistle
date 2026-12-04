//! A STORE publishes its mod-sequence and its flags as one step: a session
//! that opens the mailbox in between never indexes the new generation next to
//! the old flags.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::mpsc;
use std::time::Duration;

use super::base::deliver;
use super::*;
use crate::imap::snapshot::AFTER_STAMP;
use crate::storage::MessageCrypto;

/// How long a second session is given to finish its open while the first
/// holds the lock. It is only the time allowed to show that the open did not
/// finish; nothing is ordered by it.
const WINDOW: Duration = Duration::from_millis(300);

fn open(dir: &Path) -> std::io::Result<Snapshot> {
	Snapshot::open(dir, "alice", "INBOX", &MessageCrypto::disabled())
}

#[test]
fn store_flags_holds_the_modseq_lock_until_the_flags_are_written() {
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), "alice", b"one\r\n");
	let lock_path = dir
		.path()
		.join("accounts")
		.join("alice")
		.join("new")
		.join(".modseq_lock");
	let mut snapshot = open(dir.path()).expect("snapshot");
	let held = Rc::new(Cell::new(None));
	let probe = Rc::clone(&held);
	let path = lock_path.clone();
	AFTER_STAMP.with(|slot| {
		*slot.borrow_mut() = Some(Box::new(move || {
			let file = std::fs::File::open(&path).expect("lock file");
			probe.set(Some(matches!(
				file.try_lock(),
				Err(std::fs::TryLockError::WouldBlock)
			)));
		}));
	});
	snapshot.store_flags(1, vec![Flag::Seen]).expect("store");
	assert_eq!(
		held.get(),
		Some(true),
		"another handle must not get the lock between the stamp and the flags"
	);
	let file = std::fs::File::open(&lock_path).expect("lock file");
	file.try_lock()
		.expect("the lock is released after the STORE");
}

#[test]
fn store_flags_index_race() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = deliver(dir.path(), "alice", b"one\r\n");
	let mut first = open(dir.path()).expect("snapshot");
	first
		.store_flags(1, vec![Flag::Deleted])
		.expect("mark deleted");

	// Session A takes \Deleted off. Once it has advanced the counter and
	// stamped the message, and before it writes the flags, session B opens.
	let finished_early = Rc::new(Cell::new(None));
	let opened = Rc::new(RefCell::new(None));
	let (early, handle) = (Rc::clone(&finished_early), Rc::clone(&opened));
	let data_dir = dir.path().to_path_buf();
	AFTER_STAMP.with(|slot| {
		*slot.borrow_mut() = Some(Box::new(move || {
			let (done, finished) = mpsc::channel();
			let thread = std::thread::spawn(move || {
				let snapshot = open(&data_dir);
				let _ = done.send(());
				snapshot
			});
			early.set(Some(finished.recv_timeout(WINDOW).is_ok()));
			*handle.borrow_mut() = Some(thread);
		}));
	});
	let mut session_a = open(dir.path()).expect("snapshot");
	session_a.store_flags(1, vec![]).expect("remove \\Deleted");

	assert_eq!(
		finished_early.get(),
		Some(false),
		"B must wait for A instead of reading the new generation with the old flags"
	);
	let session_b = opened
		.borrow_mut()
		.take()
		.expect("B was started")
		.join()
		.expect("B did not panic")
		.expect("B opened");
	assert!(
		session_b.by_sequence(1).expect("message").flags.is_empty(),
		"B sees the flags A wrote"
	);

	// The index B published is trusted by the next session, and an EXPUNGE on
	// it must keep the message: the client had removed \Deleted.
	let mut later = open(dir.path()).expect("snapshot");
	assert!(later.loaded_from_index(), "the index was published");
	assert!(later.by_sequence(1).expect("message").flags.is_empty());
	assert!(later.expunge().expect("expunge").is_empty());
	let eml = dir
		.path()
		.join("accounts")
		.join("alice")
		.join("new")
		.join(format!("{id}.eml"));
	assert!(eml.exists(), "the message survives the EXPUNGE");
}
