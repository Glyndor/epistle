//! Two `epistle import` runs into one account at once.
//!
//! Invariant: after both runs finish, every message of both streams is stored
//! exactly once, each stored copy is whole, and the INBOX UIDs are unique.
//!
//! The overlap is made by a hook: the first run reads its mbox from a standard
//! input that stays open, so it stores its first entry and then waits. The
//! second run imports its whole stream into the same account while the first
//! one waits, and only then does the first run receive the rest. The hook holds
//! the first run between two deliveries, when no UID lock is held. The UID
//! assignment inside one delivery is therefore not overlapped by this case: it
//! interleaves at step boundaries only, and removing the UID lock of a delivery
//! is not caught here.

use std::io::Write;

use super::cli::{self, LINES};
use super::support::*;

#[test]
fn two_imports_into_one_account_store_every_message_once() {
	seed("two imports");
	let root = tempfile::tempdir().expect("root");
	let store = root.path().join("data");
	std::fs::create_dir_all(&store).expect("data directory");
	let config = cli::config(root.path(), "mail.toml", &store);
	let config = config.to_str().expect("UTF-8 path");

	let held_ids: Vec<usize> = (0..6).collect();
	let whole_ids: Vec<usize> = (100..110).collect();
	let (head, rest) = cli::mbox_held(&held_ids);

	let mut first = cli::spawn(&["import", "--config", config, "--account", "tester"]);
	let mut first_stdin = first.stdin.take().expect("piped standard input");
	first_stdin.write_all(&head).expect("feed the first entry");
	// The first run has stored its entry once it can see the next separator
	// and has moved on to wait for the rest of the stream.
	cli::wait_for_stored(&store, 1);

	let second = cli::run_with_input(
		&["import", "--config", config, "--account", "tester"],
		&cli::mbox(&whole_ids),
	);
	assert!(
		second.status.success(),
		"seed={SEED:#x} second import failed: {}",
		String::from_utf8_lossy(&second.stderr)
	);

	first_stdin.write_all(&rest).expect("feed the rest");
	drop(first_stdin);
	let first = first.wait_with_output().expect("wait for the first import");
	assert!(
		first.status.success(),
		"seed={SEED:#x} first import failed: {}",
		String::from_utf8_lossy(&first.stderr)
	);

	let stored = inventory(mailbox(&store), LINES, false);
	let expected: Vec<usize> = held_ids.iter().chain(&whole_ids).copied().collect();
	assert_eq!(
		stored.len(),
		expected.len(),
		"seed={SEED:#x} the store does not hold exactly the messages of both imports"
	);
	for id in &expected {
		assert_eq!(
			stored.get(id),
			Some(&1),
			"seed={SEED:#x} message {id} is not stored exactly once"
		);
	}
	let mut uids: Vec<u32> = cli::inbox(&store).into_iter().map(|(uid, _)| uid).collect();
	assert_eq!(uids.len(), expected.len(), "seed={SEED:#x} INBOX size");
	uids.sort_unstable();
	uids.dedup();
	assert_eq!(
		uids.len(),
		expected.len(),
		"seed={SEED:#x} two messages share a UID"
	);
}
