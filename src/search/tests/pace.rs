//! The pace of the indexer across accounts: one [`Pace`] drains several
//! accounts in turn and they share its window, as the indexer loop does. The
//! accounts are seeded the way `pass_tests` seeds its one account.

use crate::search::*;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use uuid::Uuid;

use crate::imap::mailbox;
use crate::search::indexer::{Pace, drain_account_until};
use crate::search::pass_tests::{WORD, crypto};
use crate::util::path_component::AccountName;

/// A data folder with `accounts` set up, each with a first pass done so that
/// the next pass reads the queue and does not rebuild from the mailbox.
fn data_with(accounts: &[&str]) -> (tempfile::TempDir, PathBuf) {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().to_path_buf();
	set_enabled(true);
	for account in accounts {
		mailbox::ensure_defaults(&data, account).expect("defaults");
		// The search key is bound to the account identifier in its marker file.
		let marker = data.join("accounts").join(account).join("account.id");
		fs::write(
			&marker,
			format!("{}\n", crate::directory_store::AccountId::new()),
		)
		.expect("marker");
		enqueue(&data, account, "seedword", 1);
		drain(&data, account, &mut Pace::default());
	}
	(dir, data)
}

fn root_of(data: &Path, account: &str) -> crate::util::path_component::AccountRoot {
	AccountName::new(account)
		.expect("account name")
		.root(data)
		.expect("account root")
}

fn body(word: &str) -> Vec<u8> {
	format!("From: a@example.org\r\nTo: b@example.org\r\nSubject: note\r\n\r\n{word} body text\r\n")
		.into_bytes()
}

/// Queues `count` messages containing [`WORD`] for `account`.
fn enqueue(data: &Path, account: &str, word: &str, count: usize) -> Vec<Uuid> {
	(0..count)
		.map(|_| {
			mailbox::append(data, account, "INBOX", &[], &body(word), &crypto()).expect("append")
		})
		.collect()
}

fn drain(data: &Path, account: &str, pace: &mut Pace) {
	drain_account_until(data, account, &crypto(), false, pace, &|| false).expect("drain");
}

fn assert_all_indexed(data: &Path, account: &str, ids: &[Uuid]) {
	let root = root_of(data, account);
	let found = query::text_candidates(&root, &crypto(), &[WORD]).expect("index");
	assert!(
		ids.iter().all(|id| found.contains(id)),
		"{account}: not every message is found"
	);
}

#[test]
fn two_accounts_sharing_one_pace_wait_for_its_window() {
	let (_dir, data) = data_with(&["alice", "bob"]);
	let alice = enqueue(&data, "alice", WORD, 150);
	let bob = enqueue(&data, "bob", WORD, 150);

	let started = Instant::now();
	let mut pace = Pace::default();
	drain(&data, "alice", &mut pace);
	drain(&data, "bob", &mut pace);

	let took = started.elapsed();
	assert!(took >= Duration::from_millis(900), "took {took:?}");
	assert_all_indexed(&data, "alice", &alice);
	assert_all_indexed(&data, "bob", &bob);
}

#[test]
fn one_account_with_its_own_pace_is_not_held_back() {
	let (_dir, data) = data_with(&["alice"]);
	let ids = enqueue(&data, "alice", WORD, 150);

	let mut pace = Pace::default();
	drain(&data, "alice", &mut pace);

	assert_eq!(pace.count, 150);
	assert_all_indexed(&data, "alice", &ids);
}

#[test]
fn a_stop_during_the_wait_ends_it_and_leaves_the_queue_for_the_next_pass() {
	let (_dir, data) = data_with(&["alice", "bob"]);
	enqueue(&data, "alice", WORD, 150);
	let bob = enqueue(&data, "bob", WORD, 150);

	let mut pace = Pace::default();
	drain(&data, "alice", &mut pace);

	// Bob's pass reaches the limit after 50 messages and waits; the stop is
	// asked for from a thread 100 ms after the wait begins.
	let flag = Arc::new(AtomicBool::new(false));
	let setter = {
		let flag = Arc::clone(&flag);
		thread::spawn(move || {
			thread::sleep(Duration::from_millis(100));
			flag.store(true, Ordering::SeqCst);
		})
	};
	let started = Instant::now();
	let stopped = drain_account_until(&data, "bob", &crypto(), false, &mut pace, &|| {
		flag.load(Ordering::SeqCst)
	})
	.expect("stopped pass");
	let waited = started.elapsed();
	setter.join().expect("setter");

	assert!(waited < Duration::from_millis(900), "waited {waited:?}");
	assert_eq!(stopped.indexed, 0);

	drain(&data, "bob", &mut Pace::default());
	assert_all_indexed(&data, "bob", &bob);
}

#[test]
fn an_owed_rebuild_goes_on_with_the_count_of_the_shared_pace() {
	let (_dir, data) = data_with(&["alice"]);
	let ids = enqueue(&data, "alice", WORD, 10);
	rebuild::request(root_of(&data, "alice").as_path()).expect("request");

	// The window is fresh and already at the limit: the rebuild's second
	// message must wait for it to end, as it would have in the indexer loop.
	let started = Instant::now();
	let mut pace = Pace::default();
	pace.count = 199;
	drain(&data, "alice", &mut pace);

	let took = started.elapsed();
	assert!(took >= Duration::from_millis(900), "took {took:?}");
	assert!(!rebuild::pending(root_of(&data, "alice").as_path()));
	assert_all_indexed(&data, "alice", &ids);
}
