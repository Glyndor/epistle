//! SMTP delivery and the cost of it.

use std::time::Instant;

use super::*;
use crate::directory_store::DirectoryHandle;
use crate::smtp::session::AcceptedMessage;
use crate::smtp::sink::MessageSink;
use crate::storage::LocalDelivery;

fn directory() -> DirectoryHandle {
	DirectoryHandle::new(crate::smtp::directory::Directory::new(
		["example.org".to_string()],
		[("alice@example.org".to_string(), "alice".to_string())],
	))
}

fn inbox(dir: &Path) -> Vec<Uuid> {
	Snapshot::open(dir, "alice", "INBOX", &MessageCrypto::disabled())
		.expect("inbox")
		.messages()
		.map(|m| m.id())
		.collect()
}

fn reply(n: usize) -> AcceptedMessage {
	AcceptedMessage {
		reverse_path: "sender@elsewhere.example".into(),
		recipients: vec!["alice@example.org".into()],
		data: message(&format!("r{n}"), "Re: Plan", "<root@x>"),
		require_tls: false,
		mailbox: None,
		tlsrpt_verified: false,
		sender_verified: false,
		no_dsn: Vec::new(),
	}
}

#[test]
fn two_deliveries_at_once_give_one_thread() {
	let (dir, crypto) = plain();
	let delivery = LocalDelivery::new(dir.path(), directory()).expect("delivery");
	std::thread::scope(|scope| {
		for n in 0..2 {
			let delivery = &delivery;
			scope.spawn(move || delivery.deliver(reply(n)).expect("deliver"));
		}
	});
	let ids = inbox(dir.path());
	assert_eq!(ids.len(), 2);
	let first = saved(dir.path(), ids[0], &crypto).expect("thread");
	assert_eq!(saved(dir.path(), ids[1], &crypto), Some(first));
}

#[test]
fn delivery_and_append_store_the_message_while_the_lock_is_busy() {
	let (dir, crypto) = plain();
	let delivery = LocalDelivery::new(dir.path(), directory()).expect("delivery");
	delivery.deliver(reply(0)).expect("first");
	let first = inbox(dir.path())[0];
	let holder = hold_lock(dir.path());
	delivery.deliver(reply(1)).expect("delivered all the same");
	let appended = append(dir.path(), &message("a", "Re: Plan", "<root@x>"), &crypto);
	drop(holder);
	let later: Vec<Uuid> = inbox(dir.path())
		.into_iter()
		.filter(|id| *id != first)
		.collect();
	assert_eq!(later.len(), 2);
	assert!(later.contains(&appended));
	for id in &later {
		assert_eq!(saved(dir.path(), *id, &crypto), None, "not saved yet");
	}
	let threads = Threads::current(dir.path(), "alice", &crypto).expect("next reader");
	for id in later {
		assert_eq!(threads.of(id), Some(first));
	}
}

/// The time a delivery takes with a mailbox of 50,000 messages. Run with
/// `cargo test --lib delivery_to_a_large_mailbox -- --ignored --nocapture`.
#[test]
#[ignore = "measurement: writes 50,000 messages"]
fn delivery_to_a_large_mailbox() {
	let (dir, crypto) = plain();
	let new = file(dir.path(), "new");
	std::fs::create_dir_all(&new).expect("mkdir");
	for n in 0..50_000 {
		std::fs::write(
			new.join(format!("{}.eml", Uuid::now_v7())),
			message(&format!("old{n}"), "Plan", ""),
		)
		.expect("write");
	}
	let start = Instant::now();
	upgrade(
		dir.path(),
		&["alice".to_string()],
		&crypto,
		&std::sync::atomic::AtomicBool::new(false),
	);
	println!("upgrade of 50,000 messages: {:?}", start.elapsed());
	// The default quota has no room for this to matter.
	let delivery = LocalDelivery::new(dir.path(), directory()).expect("delivery");
	forget_cache();
	let start = Instant::now();
	delivery.deliver(reply(0)).expect("deliver");
	println!("first delivery after a restart: {:?}", start.elapsed());
	let start = Instant::now();
	for n in 1..=50 {
		delivery.deliver(reply(n)).expect("deliver");
	}
	println!("delivery, mean of 50: {:?}", start.elapsed() / 50);
	let holder_free = Instant::now();
	for n in 0..50 {
		super::super::stored(
			dir.path(),
			"alice",
			"INBOX",
			Uuid::now_v7(),
			&message(&format!("t{n}"), "Re: Plan", "<root@x>"),
			&crypto,
		);
	}
	println!(
		"of which saving the thread, mean of 50: {:?}",
		holder_free.elapsed() / 50
	);
}
