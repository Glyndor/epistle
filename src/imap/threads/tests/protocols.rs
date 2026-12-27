//! IMAP COPY, MOVE and APPEND.

use super::*;
use crate::imap::session::tests::base::{logged_in, text};

fn threads_of(dir: &Path, mailbox: &str) -> Vec<Option<Uuid>> {
	let crypto = MessageCrypto::disabled();
	let threads = Threads::current(dir, "alice", &crypto).expect("threads");
	Snapshot::open(dir, "alice", mailbox, &crypto)
		.expect("mailbox")
		.messages()
		.map(|m| threads.of(m.id()))
		.collect()
}

/// A message in the thread of another one that its own header does not join,
/// so only being a copy keeps a copy of it there.
fn joined_by_copy(dir: &Path) -> Uuid {
	let crypto = MessageCrypto::disabled();
	let other = append(dir, &message("1", "Plan", ""), &crypto);
	let id = Uuid::now_v7();
	super::super::copied(dir, "alice", "INBOX", id, other);
	std::fs::write(
		file(dir, "new").join(format!("{id}.eml")),
		message("", "Else", ""),
	)
	.expect("write");
	other
}

#[test]
fn copy_and_move_keep_the_thread_even_while_the_lock_is_busy() {
	let (dir, _) = plain();
	let thread = joined_by_copy(dir.path());
	for name in ["Copied", "Moved"] {
		mailbox::create(dir.path(), "alice", name).expect("create");
	}
	let mut session = logged_in(dir.path());
	session.command_line("a2 SELECT INBOX");
	let holder = hold_lock(dir.path());
	let copy = text(&session.command_line("a3 COPY 2 Copied"));
	assert!(copy.contains("a3 OK"), "{copy}");
	let moved = text(&session.command_line("a4 MOVE 2 Moved"));
	assert!(moved.contains("a4 OK"), "{moved}");
	drop(holder);
	assert_eq!(threads_of(dir.path(), "Copied"), [Some(thread)]);
	assert_eq!(threads_of(dir.path(), "Moved"), [Some(thread)]);
}
