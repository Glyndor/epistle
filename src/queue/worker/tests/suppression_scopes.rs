//! Which suppressions the worker honours: the sender's own, and only while
//! they last.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::*;
use crate::queue::tests::test_remote::{FakeRemote, Script};
use crate::queue::{SuppressionList, SuppressionRules};
use crate::smtp::session::AcceptedMessage;
use crate::smtp::sink::{MemorySink, MessageSink};
use crate::storage::DeliveryOutcome;
use crate::storage::delivery_log::DeliveryLog;

const SENDER: &str = "alice@sender.example";
const TARGET: &str = "bob@remote.example";

fn queue_one(dir: &std::path::Path, sender: &str) -> FsSpool {
	queue_from(dir, sender, None, b"Subject: hi\r\n\r\nbody\r\n", None)
}

/// One message under `sender`, written under `author` when given, queued by
/// `account` when given.
fn queue_from(
	dir: &std::path::Path,
	sender: &str,
	author: Option<&str>,
	body: &[u8],
	account: Option<&str>,
) -> FsSpool {
	let spool = FsSpool::open(dir).expect("spool");
	let mut data = author
		.map(|author| format!("From: {author}\r\n").into_bytes())
		.unwrap_or_default();
	data.extend_from_slice(body);
	spool
		.store(
			&AcceptedMessage {
				reverse_path: sender.into(),
				recipients: vec![TARGET.into()],
				data,
				require_tls: false,
				mailbox: None,
				tlsrpt_verified: false,
				sender_verified: false,
				no_dsn: Vec::new(),
			},
			account,
			&BTreeMap::new(),
		)
		.expect("store");
	spool
}

async fn outcome(dir: &std::path::Path, sender: &str) -> (DeliveryOutcome, usize) {
	outcome_of(dir, queue_one(dir, sender)).await
}

async fn outcome_of(dir: &std::path::Path, spool: FsSpool) -> (DeliveryOutcome, usize) {
	let remote = FakeRemote::default();
	remote.script("remote.example", Script::rcpt(TARGET, "250 OK"));
	let worker = Worker::new(spool, Arc::new(remote.clone()), "mail.sender.example")
		.with_bounce_sink(Arc::new(MemorySink::new()) as Arc<dyn MessageSink>)
		.with_suppression(SuppressionList::open(dir).expect("suppression"))
		.with_delivery_log(DeliveryLog::open(dir, 30));
	worker.pass().await.expect("pass");
	let records = super::delivery_log::load_records(dir);
	assert_eq!(records.len(), 1);
	(records[0].outcome, remote.copies(TARGET))
}

#[tokio::test]
async fn a_bounce_of_one_account_stops_that_account_and_not_another() {
	let dir = tempfile::tempdir().expect("tempdir");
	SuppressionList::open(dir.path())
		.expect("suppression")
		.record_bounce(&SuppressionRules::default(), SENDER, TARGET, "550 5.1.1", 1)
		.expect("record");
	assert_eq!(
		outcome(dir.path(), SENDER).await,
		(DeliveryOutcome::Suppressed, 0)
	);
	let other = tempfile::tempdir().expect("tempdir");
	SuppressionList::open(other.path())
		.expect("suppression")
		.record_bounce(&SuppressionRules::default(), SENDER, TARGET, "550 5.1.1", 1)
		.expect("record");
	assert_eq!(
		outcome(other.path(), "carol@sender.example").await,
		(DeliveryOutcome::Delivered, 1),
		"another account of the same server still reaches the address"
	);
}

#[tokio::test]
async fn an_entry_past_its_lifetime_lets_the_address_be_tried_again() {
	let dir = tempfile::tempdir().expect("tempdir");
	// Recorded at the start of 1970 for one day: long over.
	SuppressionList::open(dir.path())
		.expect("suppression")
		.record_bounce(
			&SuppressionRules::default().lasting(1),
			SENDER,
			TARGET,
			"550 5.1.1",
			1,
		)
		.expect("record");
	assert_eq!(
		outcome(dir.path(), SENDER).await,
		(DeliveryOutcome::Delivered, 1)
	);
}

/// An account that submits under one address and gives another as the
/// envelope sender is still held to the lists of the address it writes as.
#[tokio::test]
async fn a_submitted_message_is_held_to_the_lists_of_the_address_it_is_written_under() {
	let list = |dir: &std::path::Path| {
		SuppressionList::open(dir)
			.expect("suppression")
			.record_bounce(&SuppressionRules::default(), SENDER, TARGET, "550 5.1.1", 1)
			.expect("record");
	};
	let body = b"Subject: hi\r\n\r\nbody\r\n";
	let dir = tempfile::tempdir().expect("tempdir");
	list(dir.path());
	let spool = queue_from(
		dir.path(),
		"bounces@sender.example",
		Some(SENDER),
		body,
		Some("alice"),
	);
	assert_eq!(
		outcome_of(dir.path(), spool).await,
		(DeliveryOutcome::Suppressed, 0)
	);
	// Mail that no account submitted is not asked about its From, which anyone can write.
	let relayed = tempfile::tempdir().expect("tempdir");
	list(relayed.path());
	let spool = queue_from(
		relayed.path(),
		"bounces@sender.example",
		Some(SENDER),
		body,
		None,
	);
	assert_eq!(
		outcome_of(relayed.path(), spool).await,
		(DeliveryOutcome::Delivered, 1)
	);
}

/// A permanent bounce of mail an account submitted writes the list named by
/// the sender's address, which belongs to the address: it is not tagged with
/// the identifier of the account, and it keeps blocking when the account name
/// passes to a new holder.
#[tokio::test]
async fn the_list_of_a_sender_is_not_tagged_and_keeps_blocking_a_new_holder() {
	let dir = tempfile::tempdir().expect("tempdir");
	register_alice(dir.path(), crate::directory_store::AccountId::new());
	let spool = queue_from(
		dir.path(),
		SENDER,
		None,
		b"Subject: hi\r\n\r\nbody\r\n",
		Some("alice"),
	);
	let remote = FakeRemote::default();
	remote.script(
		"remote.example",
		Script::rcpt(TARGET, "550 5.1.1 no such user"),
	);
	let worker = Worker::new(spool, Arc::new(remote.clone()), "mail.sender.example")
		.with_bounce_sink(Arc::new(MemorySink::new()) as Arc<dyn MessageSink>)
		.with_suppression(SuppressionList::open(dir.path()).expect("suppression"))
		.with_delivery_log(DeliveryLog::open(dir.path(), 30));
	worker.pass().await.expect("pass");

	let list = SuppressionList::open(dir.path()).expect("suppression");
	assert!(list.is_blocked(SENDER, TARGET, 0));
	let tags: Vec<String> = std::fs::read_dir(dir.path().join("suppression/accounts"))
		.expect("accounts")
		.flatten()
		.filter(|entry| entry.file_name().to_string_lossy().ends_with(".account-id"))
		.map(|entry| std::fs::read_to_string(entry.path()).expect("tag"))
		.collect();
	assert!(tags.is_empty(), "the list of the address is not tagged");

	// The name passes to a new account: the list belongs to the address, which
	// accounts can share, so it keeps blocking and the mail does not go out.
	register_alice(dir.path(), crate::directory_store::AccountId::new());
	let spool = queue_from(
		dir.path(),
		SENDER,
		None,
		b"Subject: again\r\n\r\nbody\r\n",
		Some("alice"),
	);
	let remote = FakeRemote::default();
	remote.script("remote.example", Script::rcpt(TARGET, "250 OK"));
	let worker = Worker::new(spool, Arc::new(remote.clone()), "mail.sender.example")
		.with_bounce_sink(Arc::new(MemorySink::new()) as Arc<dyn MessageSink>)
		.with_suppression(SuppressionList::open(dir.path()).expect("suppression"))
		.with_delivery_log(DeliveryLog::open(dir.path(), 30));
	worker.pass().await.expect("pass");
	assert_eq!(remote.copies(TARGET), 0);
}

/// Give the name "alice" to `id`, through a staging file and a rename as the
/// server writes the registry.
fn register_alice(dir: &std::path::Path, id: crate::directory_store::AccountId) {
	let staged = dir.join(format!(".account-ids.{}.tmp", uuid::Uuid::now_v7()));
	std::fs::write(
		&staged,
		format!(
			"[[account]]\nid = \"{id}\"\nname = \"alice\"\nsource = \"dynamic\"\ncreated_at = \"2026-12-02T10:00:00Z\"\n"
		),
	)
	.expect("staged registry");
	std::fs::rename(staged, dir.join("account-ids.toml")).expect("registry");
}

/// A refusal of the sender at `MAIL FROM` bounces the message, and is about
/// the sender: the address is not put on the suppression list, so the next
/// message to it is tried.
#[tokio::test]
async fn a_refusal_of_the_sender_does_not_suppress_the_recipient() {
	let dir = tempfile::tempdir().expect("tempdir");
	let refusing = Script {
		mail: Some("550 5.1.0 <alice@sender.example>: Sender address rejected".into()),
		..Script::rcpt(TARGET, "250 OK")
	};
	let remote = FakeRemote::default();
	remote.script("remote.example", refusing);
	let worker = Worker::new(
		queue_one(dir.path(), SENDER),
		Arc::new(remote.clone()),
		"mail.sender.example",
	)
	.with_bounce_sink(Arc::new(MemorySink::new()) as Arc<dyn MessageSink>)
	.with_suppression(SuppressionList::open(dir.path()).expect("suppression"));
	assert_eq!(worker.pass().await.expect("pass"), 0);
	assert_eq!(remote.copies(TARGET), 0);
	assert_eq!(
		outcome(dir.path(), SENDER).await,
		(DeliveryOutcome::Delivered, 1),
		"the address was not suppressed by the sender's refusal"
	);
}

/// An answer to the recipient's own `RCPT TO`, or to the final dot when the
/// recipient was the only one accepted, still suppresses the address.
#[tokio::test]
async fn a_refusal_of_the_address_suppresses_it() {
	let refused_at_rcpt = Script::rcpt(TARGET, "550 5.1.1 no such user");
	let refused_at_end = Script {
		data: Some("550 5.1.1 no such user".into()),
		..Script::default()
	};
	for script in [refused_at_rcpt, refused_at_end] {
		let dir = tempfile::tempdir().expect("tempdir");
		let remote = FakeRemote::default();
		remote.script("remote.example", script);
		let worker = Worker::new(
			queue_one(dir.path(), SENDER),
			Arc::new(remote.clone()),
			"mail.sender.example",
		)
		.with_bounce_sink(Arc::new(MemorySink::new()) as Arc<dyn MessageSink>)
		.with_suppression(SuppressionList::open(dir.path()).expect("suppression"));
		assert_eq!(worker.pass().await.expect("pass"), 0);
		assert_eq!(
			outcome(dir.path(), SENDER).await,
			(DeliveryOutcome::Suppressed, 0)
		);
	}
}

/// One message from [`SENDER`] to each of `recipients`.
fn queue_to(dir: &std::path::Path, recipients: &[&str]) -> FsSpool {
	let spool = FsSpool::open(dir).expect("spool");
	spool
		.store(
			&AcceptedMessage {
				reverse_path: SENDER.into(),
				recipients: recipients
					.iter()
					.map(|recipient| recipient.to_string())
					.collect(),
				data: b"Subject: hi\r\n\r\nbody\r\n".to_vec(),
				require_tls: false,
				mailbox: None,
				tlsrpt_verified: false,
				sender_verified: false,
				no_dsn: Vec::new(),
			},
			None,
			&BTreeMap::new(),
		)
		.expect("store");
	spool
}

/// A refusal at the final dot that does not say which recipient it is about
/// suppresses none of the recipients accepted with it; when one recipient was
/// accepted alone, the same refusal is about it and suppresses it.
#[tokio::test]
async fn a_refusal_at_the_final_dot_suppresses_only_a_lone_recipient() {
	let refused_at_end = || Script {
		data: Some("550 5.1.1 no such user".into()),
		..Script::default()
	};
	let other = "carol@remote.example";
	let dir = tempfile::tempdir().expect("tempdir");
	let remote = FakeRemote::default();
	remote.script("remote.example", refused_at_end());
	let worker = Worker::new(
		queue_to(dir.path(), &[TARGET, other]),
		Arc::new(remote.clone()),
		"mail.sender.example",
	)
	.with_bounce_sink(Arc::new(MemorySink::new()) as Arc<dyn MessageSink>)
	.with_suppression(SuppressionList::open(dir.path()).expect("suppression"));
	assert_eq!(worker.pass().await.expect("pass"), 0);
	let list = SuppressionList::open(dir.path()).expect("suppression");
	assert!(!list.is_blocked(SENDER, TARGET, 0), "accepted with another");
	assert!(!list.is_blocked(SENDER, other, 0), "accepted with another");

	let dir = tempfile::tempdir().expect("tempdir");
	let remote = FakeRemote::default();
	remote.script("remote.example", refused_at_end());
	let worker = Worker::new(
		queue_to(dir.path(), &[TARGET]),
		Arc::new(remote.clone()),
		"mail.sender.example",
	)
	.with_bounce_sink(Arc::new(MemorySink::new()) as Arc<dyn MessageSink>)
	.with_suppression(SuppressionList::open(dir.path()).expect("suppression"));
	assert_eq!(worker.pass().await.expect("pass"), 0);
	assert!(
		SuppressionList::open(dir.path())
			.expect("suppression")
			.is_blocked(SENDER, TARGET, 0),
		"the lone recipient is suppressed"
	);
}
