//! What is listed and read to find the messages without a thread: nothing
//! when nothing changed, never under the lock, and a bounded number of
//! messages for one call.

use std::time::{Duration, UNIX_EPOCH};

use super::*;
use crate::imap::threads::disk::counts;
use crate::imap::threads::upgrade::PASS;

/// Date the message directories in the past, as ones left alone for a while.
fn age(dir: &Path, seconds: u64) {
	for name in ["new", "folders"] {
		let Ok(directory) = std::fs::File::open(file(dir, name)) else {
			continue;
		};
		directory
			.set_modified(UNIX_EPOCH + Duration::from_secs(seconds))
			.expect("date");
	}
}

/// Store a message as another process would, without saving a thread.
fn arrive(dir: &Path, raw: &[u8], seconds: u64) -> Uuid {
	let id = Uuid::now_v7();
	std::fs::create_dir_all(file(dir, "new")).expect("mkdir");
	let path = file(dir, "new").join(format!("{id}.eml"));
	std::fs::write(&path, raw).expect("write");
	date(dir, id, seconds);
	id
}

fn current(dir: &Path, crypto: &MessageCrypto) -> Threads {
	Threads::current(dir, "alice", crypto).expect("threads")
}

#[test]
fn nothing_is_listed_while_the_directories_look_as_when_nothing_was_missing() {
	let (dir, crypto) = plain();
	let id = append(dir.path(), &message("1", "Plan", ""), &crypto);
	age(dir.path(), 1_000);
	counts::reset();
	current(dir.path(), &crypto);
	assert_eq!(counts::listings(), 1);
	counts::reset();
	assert_eq!(current(dir.path(), &crypto).of(id), Some(id));
	assert_eq!((counts::listings(), counts::reads()), (0, 0));
}

#[test]
fn a_message_another_process_stores_after_the_listing_is_found() {
	let (dir, crypto) = plain();
	let first = append(dir.path(), &message("1", "Plan", ""), &crypto);
	age(dir.path(), 1_000);
	current(dir.path(), &crypto);
	let reply = arrive(dir.path(), &message("2", "Re: Plan", "<1@x>"), 2_000);
	age(dir.path(), 2_000);
	assert_eq!(current(dir.path(), &crypto).of(reply), Some(first));
}

#[test]
fn no_message_is_listed_while_the_thread_lock_is_held() {
	let (dir, crypto) = plain();
	arrive(dir.path(), &message("1", "Plan", ""), 1_000);
	counts::reset();
	current(dir.path(), &crypto);
	super::super::save(
		dir.path(),
		"alice",
		Uuid::now_v7(),
		None,
		&message("2", "Plan", ""),
		&crypto,
		&Wait::default(),
	)
	.expect("save");
	// The keys are worked out from the messages: that lists them too.
	std::fs::remove_file(file(dir.path(), ".thread_keys")).expect("remove");
	forget_cache();
	current(dir.path(), &crypto);
	assert!(counts::listings() >= 3, "{}", counts::listings());
	assert_eq!(counts::locked_listings(), 0);
}

#[test]
fn a_compaction_lists_without_the_lock() {
	let (dir, crypto) = plain();
	super::super::compact_often();
	counts::reset();
	for n in 0..20 {
		let raw = message(&n.to_string(), "Plan", "");
		super::super::stored(dir.path(), "alice", "INBOX", Uuid::now_v7(), &raw, &crypto);
	}
	assert!(counts::listings() > 0, "no compaction ran");
	assert_eq!(counts::locked_listings(), 0);
}

#[test]
fn one_call_reads_a_bounded_number_and_saves_the_ones_it_is_asked_for() {
	let (dir, crypto) = plain();
	let ids: Vec<Uuid> = (0..PASS + 20)
		.map(|n| {
			let raw = message(&n.to_string(), "Plan", "");
			arrive(dir.path(), &raw, 1_000 + n as u64)
		})
		.collect();
	let newest = ids[ids.len() - 1];
	counts::reset();
	let first = current(dir.path(), &crypto);
	assert_eq!(counts::reads(), PASS / 2);
	assert_eq!(saved(dir.path(), ids[0], &crypto), Some(ids[0]));
	assert_eq!(saved(dir.path(), newest, &crypto), None);
	counts::reset();
	assert_eq!(first.of(newest), Some(newest));
	assert_eq!(counts::reads(), 1);
	for id in &ids {
		first.of(*id);
	}
	assert_eq!(counts::reads(), PASS - PASS / 2);
	// A later call goes on; the earlier one then finds what it saved.
	let second = current(dir.path(), &crypto);
	for id in &ids {
		assert_eq!(second.of(*id), Some(*id));
	}
}

#[test]
fn two_handles_on_one_account_give_one_thread_to_a_message() {
	let (dir, crypto) = plain();
	let ids: Vec<Uuid> = (0..PASS + 20)
		.map(|n| {
			let raw = message(&n.to_string(), "Plan", "");
			arrive(dir.path(), &raw, 1_000 + n as u64)
		})
		.collect();
	let newest = ids[ids.len() - 1];
	let one = current(dir.path(), &crypto);
	let other = current(dir.path(), &crypto);
	let thread = other.of(newest);
	assert!(thread.is_some());
	assert_eq!(one.of(newest), thread);
}
