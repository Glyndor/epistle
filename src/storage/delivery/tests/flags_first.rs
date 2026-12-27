//! A delivered message is never visible before its flags file: a reader
//! that lists `new/` and finds the `.eml` also finds the `.flags`. Every
//! delivery takes a mod-sequence of its own, stamped before it is visible.

use std::sync::Barrier;

use super::base::{directory, message};
use super::*;

/// How many deliveries are raced against a reader.
const ROUNDS: usize = 150;

#[test]
fn a_visible_message_already_has_its_flags_file() {
	for _ in 0..ROUNDS {
		let dir = tempfile::tempdir().expect("tempdir");
		let account = dir.path().join("accounts").join("alice");
		fs::create_dir_all(&account).expect("mkdir");
		fs::write(account.join("filter.sieve"), "addflag \"\\\\Seen\"; keep;").expect("filter");
		let delivery = LocalDelivery::new(dir.path(), directory()).expect("delivery");
		let new_dir = account.join("new");
		let start = Barrier::new(2);
		std::thread::scope(|scope| {
			let reader = scope.spawn(|| {
				start.wait();
				loop {
					let eml = fs::read_dir(&new_dir).ok().and_then(|entries| {
						entries
							.flatten()
							.map(|entry| entry.path())
							.find(|path| path.extension().is_some_and(|ext| ext == "eml"))
					});
					if let Some(eml) = eml {
						return fs::read_to_string(eml.with_extension("flags"));
					}
					std::thread::yield_now();
				}
			});
			start.wait();
			delivery
				.deliver(message(&["alice@example.org"]))
				.expect("deliver");
			let flags = reader.join().expect("reader");
			let flags = flags.expect("the flags file exists once the message is visible");
			assert!(flags.contains("seen"), "{flags}");
		});
	}
}

/// The mod-sequences stamped on the messages of `account`, in order.
fn stamps(account: &std::path::Path) -> Vec<u64> {
	let mut stamps: Vec<u64> = fs::read_dir(account.join("new"))
		.expect("new")
		.flatten()
		.map(|entry| entry.path())
		.filter(|path| path.extension().is_some_and(|ext| ext == "modseq"))
		.map(|path| {
			let text = fs::read_to_string(path).expect("the stamp");
			text.trim().parse::<u64>().expect("a number")
		})
		.collect();
	stamps.sort();
	stamps
}

#[test]
fn a_delivered_message_is_stamped_with_a_mod_sequence_above_the_default() {
	let dir = tempfile::tempdir().expect("tempdir");
	let account = dir.path().join("accounts").join("alice");
	fs::create_dir_all(&account).expect("mkdir");
	let delivery = LocalDelivery::new(dir.path(), directory()).expect("delivery");
	delivery
		.deliver(message(&["alice@example.org"]))
		.expect("deliver");
	let modseq = stamps(&account);
	assert_eq!(modseq.len(), 1, "{modseq:?}");
	assert!(
		modseq[0] > 1,
		"a delivered message is newer than the default 1: {modseq:?}"
	);
}

#[test]
fn two_deliveries_at_the_same_time_get_different_mod_sequences() {
	let dir = tempfile::tempdir().expect("tempdir");
	let account = dir.path().join("accounts").join("alice");
	fs::create_dir_all(&account).expect("mkdir");
	let start = Barrier::new(2);
	std::thread::scope(|scope| {
		for _ in 0..2 {
			scope.spawn(|| {
				let delivery = LocalDelivery::new(dir.path(), directory()).expect("delivery");
				start.wait();
				delivery
					.deliver(message(&["alice@example.org"]))
					.expect("deliver");
			});
		}
	});
	let modseq = stamps(&account);
	assert_eq!(modseq.len(), 2, "{modseq:?}");
	assert_ne!(modseq[0], modseq[1], "two messages share one mod-sequence");
}

#[test]
fn a_message_delivered_later_is_the_only_one_above_the_last_mod_sequence_seen() {
	let dir = tempfile::tempdir().expect("tempdir");
	let account = dir.path().join("accounts").join("alice");
	fs::create_dir_all(&account).expect("mkdir");
	let delivery = LocalDelivery::new(dir.path(), directory()).expect("delivery");
	delivery
		.deliver(message(&["alice@example.org"]))
		.expect("first");
	let seen = *stamps(&account)
		.last()
		.expect("the first message is stamped");
	delivery
		.deliver(message(&["alice@example.org"]))
		.expect("second");
	let changed = stamps(&account)
		.into_iter()
		.filter(|modseq| *modseq > seen)
		.count();
	assert_eq!(changed, 1, "CHANGEDSINCE reports the one delivered since");
}
