//! A STORE publishes its mod-sequence and its flags as one step: a session
//! that opens the mailbox in between never indexes the new generation next to
//! the old flags.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::mpsc;
use std::time::Duration;

use super::base::deliver;
use super::*;
use crate::imap::snapshot::{AFTER_STAMP, FlagUpdate};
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

/// A flag change works on the flags on disk while the mailbox lock is held:
/// a change another session makes while this one holds the lock is applied to
/// what this one wrote, so neither flag is lost.
#[test]
fn update_flags_keeps_a_flag_another_session_sets_meanwhile() {
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), "alice", b"one\r\n");
	let mut session_a = open(dir.path()).expect("snapshot");

	// Session B starts once A has stamped the message and before A writes the
	// flags. It must wait for A's lock, then add \Flagged to what A wrote.
	let finished_early = Rc::new(Cell::new(None));
	let started = Rc::new(RefCell::new(None));
	let (early, handle) = (Rc::clone(&finished_early), Rc::clone(&started));
	let data_dir = dir.path().to_path_buf();
	AFTER_STAMP.with(|slot| {
		*slot.borrow_mut() = Some(Box::new(move || {
			let (done, finished) = mpsc::channel();
			let thread = std::thread::spawn(move || {
				let mut session_b = open(&data_dir).expect("snapshot");
				let flags = session_b
					.update_flags(1, None, |current| {
						let mut next = current.to_vec();
						next.push(Flag::Flagged);
						next
					})
					.map(|update| update.changed());
				let _ = done.send(());
				flags
			});
			early.set(Some(finished.recv_timeout(WINDOW).is_ok()));
			*handle.borrow_mut() = Some(thread);
		}));
	});
	session_a
		.update_flags(1, None, |current| {
			let mut next = current.to_vec();
			next.push(Flag::Seen);
			next
		})
		.expect("add \\Seen");

	assert_eq!(
		finished_early.get(),
		Some(false),
		"B must wait for A's lock instead of writing over A's flags"
	);
	let result = started
		.borrow_mut()
		.take()
		.expect("B was started")
		.join()
		.expect("B did not panic");
	assert!(
		result.expect("B applied its change"),
		"B changed the flags it found"
	);
	let stored = open(dir.path()).expect("snapshot");
	let flags = &stored.by_sequence(1).expect("message").flags;
	assert!(
		flags.contains(&Flag::Seen) && flags.contains(&Flag::Flagged),
		"both changes must be on disk: {flags:?}"
	);
}

/// A change with UNCHANGEDSINCE is refused when another session stored the
/// message after the modification sequence this session read. The sequence is
/// judged on disk under the lock, so the stale copy does not decide.
#[test]
fn update_flags_refuses_a_message_changed_after_unchanged_since() {
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), "alice", b"one\r\n");
	let mut session_a = open(dir.path()).expect("snapshot");
	let since = session_a.by_sequence(1).expect("message").modseq;
	let mut session_b = open(dir.path()).expect("snapshot");
	session_b
		.store_flags(1, vec![Flag::Flagged])
		.expect("store");

	let update = session_a
		.update_flags(1, Some(since), |current| {
			let mut next = current.to_vec();
			next.push(Flag::Seen);
			next
		})
		.expect("update");
	assert!(
		matches!(update, FlagUpdate::Modified),
		"the message changed after UNCHANGEDSINCE, so the change is refused"
	);
	let stored = open(dir.path()).expect("snapshot");
	let flags = &stored.by_sequence(1).expect("message").flags;
	assert!(
		flags.contains(&Flag::Flagged) && !flags.contains(&Flag::Seen),
		"a refused change is not written: {flags:?}"
	);
}

/// A flag change whose sidecar exists but cannot be read is an error, and the
/// sidecar keeps the flags it holds. Without read permission the read fails
/// while the write, which only needs the directory, would still succeed.
#[cfg(unix)]
#[test]
fn update_flags_refuses_a_sidecar_it_cannot_read() {
	use std::os::unix::fs::PermissionsExt;
	let dir = tempfile::tempdir().expect("tempdir");
	let id = deliver(dir.path(), "alice", b"one\r\n");
	let sidecar = dir
		.path()
		.join("accounts")
		.join("alice")
		.join("new")
		.join(format!("{id}.flags"));
	let mut marking = open(dir.path()).expect("snapshot");
	marking.store_flags(1, vec![Flag::Deleted]).expect("mark");
	let mut snapshot = open(dir.path()).expect("snapshot");
	std::fs::set_permissions(&sidecar, std::fs::Permissions::from_mode(0o000)).expect("unreadable");
	assert!(
		std::fs::read(&sidecar).is_err(),
		"this test needs a sidecar that cannot be read, so it must not run as root"
	);

	let result = snapshot.update_flags(1, None, |current| {
		let mut next = current.to_vec();
		next.push(Flag::Seen);
		next
	});
	assert!(result.is_err(), "a sidecar that cannot be read is an error");
	std::fs::set_permissions(&sidecar, std::fs::Permissions::from_mode(0o644))
		.expect("readable again");
	let stored = open(dir.path()).expect("snapshot");
	let flags = &stored.by_sequence(1).expect("message").flags;
	assert!(
		flags.contains(&Flag::Deleted) && !flags.contains(&Flag::Seen),
		"the stored flags are not replaced: {flags:?}"
	);
}
