//! UID EXPUNGE names many messages: what each costs must not grow with how
//! many were named.

use std::time::{Duration, Instant};

use super::{deliver, logged_in, text};
use crate::imap::session::state::State;

/// A selected inbox of `messages` messages, all `\\Deleted`.
fn deleted_inbox(messages: usize) -> (tempfile::TempDir, super::Session) {
	let dir = tempfile::tempdir_in(".").unwrap();
	for _ in 0..messages {
		deliver(dir.path(), b"Subject: x\r\n\r\nbody\r\n");
	}
	let mut session = logged_in(dir.path());
	session.command_line("s SELECT INBOX");
	session.command_line("t STORE 1:* +FLAGS.SILENT (\\Deleted)");
	(dir, session)
}

/// The fastest of three runs naming a million UIDs that none of the
/// `messages` messages holds.
fn cost(messages: usize) -> Duration {
	let (_dir, mut session) = deleted_inbox(messages);
	let State::Selected { snapshot, .. } = &mut session.state else {
		panic!("no mailbox selected");
	};
	let named: Vec<u32> = (10_000_000..11_000_000).collect();
	(0..3)
		.map(|_| {
			let start = Instant::now();
			let expunged = snapshot.expunge_uids(&named).expect("expunge");
			assert!(expunged.is_empty());
			start.elapsed()
		})
		.min()
		.expect("three runs")
}

/// With sixteen times the messages the cost stays close to that of reading
/// the named set once. Searching the set for each message would cost sixteen
/// times as much.
#[test]
fn the_cost_of_uid_expunge_does_not_multiply_messages_by_named_uids() {
	let few = cost(100);
	let many = cost(1_600);
	assert!(
		many < few * 5,
		"sixteen times the messages cost {many:?} against {few:?}"
	);
}

#[test]
fn uid_expunge_of_other_uids_removes_nothing() {
	let (_dir, mut session) = deleted_inbox(4);
	let kept = text(&session.command_line("e UID EXPUNGE 100:200"));
	assert_eq!(kept, "e OK EXPUNGE completed\r\n");
	let removed = text(&session.command_line("f UID EXPUNGE 3:200"));
	assert_eq!(
		removed,
		"* 3 EXPUNGE\r\n* 3 EXPUNGE\r\nf OK EXPUNGE completed\r\n"
	);
}
