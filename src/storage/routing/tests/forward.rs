//! What the routing sink queues for a forwarding delivery: the forwarded
//! copy names the forwarding address in `Delivered-To`, and a copy that
//! comes back is bounced with 5.4.6 instead of going round again.

use super::*;
use crate::queue::srs::{Srs, SrsKeys};
use crate::storage::FsSpool;
use crate::test_support::fixtures::fresh_secret;

fn sink(dir: &std::path::Path) -> SplitDelivery {
	let directory = DirectoryHandle::new(
		crate::smtp::directory::Directory::new(
			["example.org".to_string()],
			[("alice@example.org".to_string(), "alice".to_string())],
		)
		.with_forwards([(
			"alice".to_string(),
			(vec!["ext@other.example".to_string()], false),
		)]),
	);
	SplitDelivery::new(dir, directory).expect("sink")
}

fn inbound(data: &[u8]) -> AcceptedMessage {
	AcceptedMessage {
		reverse_path: "s@x.example".into(),
		recipients: vec!["alice@example.org".into()],
		data: data.to_vec(),
		require_tls: false,
		mailbox: None,
		tlsrpt_verified: false,
		sender_verified: false,
		no_dsn: Vec::new(),
	}
}

fn queued(dir: &std::path::Path) -> Vec<crate::storage::SpoolEntry> {
	let spool = FsSpool::open(dir).expect("spool");
	spool
		.list()
		.expect("list")
		.into_iter()
		.map(|id| spool.load(id).expect("entry"))
		.collect()
}

#[test]
fn a_forwarded_copy_names_the_forwarding_address() {
	let dir = tempfile::tempdir().expect("tempdir");
	sink(dir.path())
		.deliver(inbound(b"Subject: hi\r\n\r\nbody\r\n"))
		.expect("routed");
	let entries = queued(dir.path());
	assert_eq!(entries.len(), 1);
	assert_eq!(entries[0].envelope.recipients, ["ext@other.example"]);
	let text = String::from_utf8_lossy(&entries[0].data);
	assert!(
		text.starts_with("Delivered-To: alice@example.org\r\n"),
		"{text}"
	);
	assert!(!text.contains("Return-Path:"), "a relay adds none: {text}");
}

/// A copy of a message that asked for REQUIRETLS asks for it too, and a copy
/// of one that did not does not.
#[test]
fn a_forwarded_copy_keeps_the_requirement_for_verified_tls() {
	for requested in [true, false] {
		let dir = tempfile::tempdir().expect("tempdir");
		let mut message = inbound(b"Subject: hi\r\n\r\nbody\r\n");
		message.require_tls = requested;
		sink(dir.path()).deliver(message).expect("routed");
		let entries = queued(dir.path());
		assert_eq!(entries.len(), 1);
		assert_eq!(entries[0].envelope.recipients, ["ext@other.example"]);
		assert_eq!(entries[0].envelope.require_tls, requested);
	}
}

#[test]
fn a_copy_that_comes_back_is_bounced_with_5_4_6_and_not_forwarded() {
	let dir = tempfile::tempdir().expect("tempdir");
	sink(dir.path())
		.deliver(inbound(
			b"Delivered-To: alice@example.org\r\nSubject: hi\r\n\r\nbody\r\n",
		))
		.expect("routed");
	let entries = queued(dir.path());
	assert_eq!(entries.len(), 1, "only the bounce");
	let bounce = &entries[0];
	assert_eq!(
		bounce.envelope.reverse_path, "",
		"a DSN has the null sender"
	);
	assert_eq!(bounce.envelope.recipients, ["s@x.example"]);
	let text = String::from_utf8_lossy(&bounce.data);
	assert!(text.contains("Status: 5.4.6"), "{text}");
	assert!(
		text.contains("mail forwarding loop for alice@example.org"),
		"{text}"
	);
}

#[test]
fn inbound_mail_is_forwarded_without_tls_required() {
	let dir = tempfile::tempdir().expect("tempdir");
	sink(dir.path())
		.deliver(inbound(b"TLS-Required: No\r\nSubject: hi\r\n\r\nbody\r\n"))
		.expect("routed");
	let entries = queued(dir.path());
	assert_eq!(entries.len(), 1);
	let text = String::from_utf8_lossy(&entries[0].data).to_ascii_lowercase();
	assert!(!text.contains("tls-required"), "{text}");
}

/// A forward sends the message on as it arrived: the `Sender` rule is asked
/// of a submission, not of what the server queues itself.
#[test]
fn a_forwarded_copy_keeps_the_sender_it_arrived_with() {
	let dir = tempfile::tempdir().expect("tempdir");
	sink(dir.path())
		.deliver(inbound(
			b"Sender: list-bounces@elsewhere.example\r\nSubject: hi\r\n\r\nbody\r\n",
		))
		.expect("routed");
	let entries = queued(dir.path());
	assert_eq!(entries.len(), 1);
	assert_eq!(entries[0].envelope.recipients, ["ext@other.example"]);
	let text = String::from_utf8_lossy(&entries[0].data);
	assert!(
		text.contains("Sender: list-bounces@elsewhere.example\r\n"),
		"{text}"
	);
}

/// The same sink with SRS on, so a forward rewrites its sender.
fn srs_sink(dir: &std::path::Path) -> SplitDelivery {
	let secret = fresh_secret();
	sink(dir).with_srs_keys(
		SrsKeys::global_only(Srs::new(secret.as_bytes())),
		"relay.example",
	)
}

/// Mail from `sender` to alice, which forwards it to ext@other.example.
fn from(sender: &str) -> AcceptedMessage {
	AcceptedMessage {
		reverse_path: sender.into(),
		..inbound(b"Subject: hi\r\n\r\nbody\r\n")
	}
}

#[test]
fn a_forward_whose_srs_sender_would_exceed_254_octets_is_reported_back() {
	let dir = tempfile::tempdir().expect("tempdir");
	let sender = format!("{}@forwarder.example", "a".repeat(236));
	srs_sink(dir.path()).deliver(from(&sender)).expect("routed");
	let entries = queued(dir.path());
	assert_eq!(entries.len(), 1, "only the failure report is queued");
	assert_eq!(
		entries[0].envelope.reverse_path, "",
		"a DSN has the null sender"
	);
	assert_eq!(entries[0].envelope.recipients, [sender]);
	let text = String::from_utf8_lossy(&entries[0].data);
	assert!(
		text.contains("550 5.6.0 the rewritten sender would exceed the address length limit"),
		"{text}"
	);
}

#[test]
fn a_forward_with_a_72_octet_sender_is_still_forwarded_under_srs() {
	let dir = tempfile::tempdir().expect("tempdir");
	let sender = format!("{}@origin.example", "a".repeat(72));
	srs_sink(dir.path()).deliver(from(&sender)).expect("routed");
	let entries = queued(dir.path());
	assert_eq!(entries.len(), 1);
	assert_eq!(entries[0].envelope.recipients, ["ext@other.example"]);
	assert!(
		entries[0].envelope.reverse_path.starts_with("SRS0="),
		"{}",
		entries[0].envelope.reverse_path
	);
}

#[test]
fn without_srs_a_long_sender_is_forwarded_as_it_arrived() {
	let dir = tempfile::tempdir().expect("tempdir");
	let sender = format!("{}@forwarder.example", "a".repeat(236));
	sink(dir.path()).deliver(from(&sender)).expect("routed");
	let entries = queued(dir.path());
	assert_eq!(entries.len(), 1);
	assert_eq!(entries[0].envelope.recipients, ["ext@other.example"]);
	assert_eq!(entries[0].envelope.reverse_path, sender);
}

/// The SRS sink with alice forwarding to each of `targets`.
fn srs_sink_forwarding_to(dir: &std::path::Path, targets: &[&str]) -> SplitDelivery {
	let directory = DirectoryHandle::new(
		crate::smtp::directory::Directory::new(
			["example.org".to_string()],
			[("alice@example.org".to_string(), "alice".to_string())],
		)
		.with_forwards([(
			"alice".to_string(),
			(
				targets.iter().map(|target| target.to_string()).collect(),
				false,
			),
		)]),
	);
	let secret = fresh_secret();
	SplitDelivery::new(dir, directory)
		.expect("sink")
		.with_srs_keys(
			SrsKeys::global_only(Srs::new(secret.as_bytes())),
			"relay.example",
		)
}

/// The SRS sink where `team@example.org` is an alias of alice, who forwards
/// to ext@other.example.
fn alias_srs_sink(dir: &std::path::Path) -> SplitDelivery {
	let directory = DirectoryHandle::new(
		crate::smtp::directory::Directory::new(
			["example.org".to_string()],
			[("alice@example.org".to_string(), "alice".to_string())],
		)
		.with_forwards([(
			"alice".to_string(),
			(vec!["ext@other.example".to_string()], false),
		)])
		.with_aliases([(
			"team@example.org".to_string(),
			crate::smtp::directory::AliasSpec {
				members: vec!["alice@example.org".to_string()],
				senders: Vec::new(),
				hidden: false,
				list_id: None,
			},
		)]),
	);
	let secret = fresh_secret();
	SplitDelivery::new(dir, directory)
		.expect("sink")
		.with_srs_keys(
			SrsKeys::global_only(Srs::new(secret.as_bytes())),
			"relay.example",
		)
}

#[test]
fn refuse_unreturnable_forward_honours_no_dsn() {
	let dir = tempfile::tempdir().expect("tempdir");
	let sender = format!("{}@forwarder.example", "a".repeat(236));
	let mut message = from(&sender);
	message.no_dsn = vec!["alice@example.org".into()];

	srs_sink(dir.path()).deliver(message).expect("routed");

	assert!(queued(dir.path()).is_empty());
}

#[test]
fn refuse_unreturnable_forward_honours_alias_no_dsn() {
	let dir = tempfile::tempdir().expect("tempdir");
	let sender = format!("{}@forwarder.example", "a".repeat(236));
	let mut message = from(&sender);
	message.recipients = vec!["team@example.org".into()];
	message.no_dsn = vec!["team@example.org".into()];

	alias_srs_sink(dir.path()).deliver(message).expect("routed");

	assert!(queued(dir.path()).is_empty());
}

/// A null-sender message (a bounce) is never forwarded by an account forward
/// (`account_forwards` in `storage/delivery/policy.rs`), so under SRS it queues
/// neither a copy nor a failure report.
#[test]
fn srs_on_a_null_sender_is_not_forwarded_and_gets_no_report() {
	let dir = tempfile::tempdir().expect("tempdir");
	srs_sink(dir.path()).deliver(from("")).expect("routed");
	assert!(queued(dir.path()).is_empty());
}

#[test]
fn two_forwards_of_a_maximum_length_sender_are_each_reported_and_none_sent() {
	let dir = tempfile::tempdir().expect("tempdir");
	let sender = format!("{}@forwarder.example", "a".repeat(236));
	srs_sink_forwarding_to(dir.path(), &["ext@other.example", "ext2@other.example"])
		.deliver(from(&sender))
		.expect("routed");
	let entries = queued(dir.path());
	assert_eq!(entries.len(), 2, "one failure report per forward");
	for entry in &entries {
		assert_eq!(entry.envelope.reverse_path, "", "a DSN has the null sender");
		assert_eq!(entry.envelope.recipients, [sender.as_str()]);
	}
}

/// The octets the rewritten sender takes when the sender's local part is
/// `local_len` octets at `forwarder.example`, by the same global SRS rewrite
/// the sink runs (`Srs::forward`, which the sink's `forward_sender` calls).
fn rewritten_len(local_len: usize) -> usize {
	Srs::new(b"length-probe")
		.forward(
			&"a".repeat(local_len),
			"forwarder.example",
			"relay.example",
			0,
		)
		.len()
}

/// The longest sender local part whose SRS rewrite still fits in 254 octets.
fn longest_local_part_that_rewrites_to_254() -> usize {
	let found = (1..=254)
		.rev()
		.find(|&n| rewritten_len(n) <= 254)
		.expect("a local part that fits");
	assert_eq!(rewritten_len(found), 254, "the boundary is exact");
	found
}

#[test]
fn srs_rewrite_at_254_octets_is_forwarded_and_one_more_octet_is_reported() {
	let boundary = longest_local_part_that_rewrites_to_254();
	assert_eq!(boundary, 209, "45 fixed octets plus the local part");

	let dir = tempfile::tempdir().expect("tempdir");
	let fits = format!("{}@forwarder.example", "a".repeat(boundary));
	srs_sink(dir.path()).deliver(from(&fits)).expect("routed");
	let entries = queued(dir.path());
	assert_eq!(entries.len(), 1);
	assert_eq!(entries[0].envelope.recipients, ["ext@other.example"]);
	let reverse_path = &entries[0].envelope.reverse_path;
	assert!(reverse_path.starts_with("SRS0="), "{reverse_path}");
	assert_eq!(reverse_path.len(), 254, "{reverse_path}");

	let dir = tempfile::tempdir().expect("tempdir");
	let one_more = format!("{}@forwarder.example", "a".repeat(boundary + 1));
	assert_eq!(rewritten_len(boundary + 1), 255);
	srs_sink(dir.path())
		.deliver(from(&one_more))
		.expect("routed");
	let entries = queued(dir.path());
	assert_eq!(entries.len(), 1, "only the failure report is queued");
	assert_eq!(
		entries[0].envelope.reverse_path, "",
		"a DSN has the null sender"
	);
	assert_eq!(entries[0].envelope.recipients, [one_more.as_str()]);
	let text = String::from_utf8_lossy(&entries[0].data);
	assert!(
		text.contains("Final-Recipient: rfc822; ext@other.example\r\n"),
		"{text}"
	);
	assert!(
		text.contains("550 5.6.0 the rewritten sender would exceed the address length limit"),
		"{text}"
	);
}

#[test]
fn an_overlong_rewrite_is_still_reported_when_no_dsn_names_someone_else() {
	let dir = tempfile::tempdir().expect("tempdir");
	let boundary = longest_local_part_that_rewrites_to_254();
	let sender = format!("{}@forwarder.example", "a".repeat(boundary + 1));
	let mut message = from(&sender);
	message.no_dsn = vec!["bob@example.org".into()];

	srs_sink(dir.path()).deliver(message).expect("routed");

	let entries = queued(dir.path());
	assert_eq!(entries.len(), 1, "the report still goes out");
	assert_eq!(entries[0].envelope.recipients, [sender.as_str()]);
	let text = String::from_utf8_lossy(&entries[0].data);
	assert!(
		text.contains("Final-Recipient: rfc822; ext@other.example\r\n"),
		"{text}"
	);
}

/// A bounce that comes back through SRS is queued to the original sender with
/// the REQUIRETLS requirement it arrived with, whichever way it was set.
#[test]
fn a_bounce_that_comes_back_through_srs_keeps_the_requirement_for_verified_tls() {
	for requested in [true, false] {
		let dir = tempfile::tempdir().expect("tempdir");
		let secret = b"requiretls bounce secret";
		let now_days = std::time::SystemTime::now()
			.duration_since(std::time::UNIX_EPOCH)
			.map(|d| d.as_secs() / 86_400)
			.unwrap_or(0);
		let srs_address =
			Srs::new(secret).forward("origsender", "origin.example", "relay.example", now_days);
		let bounce = AcceptedMessage {
			reverse_path: String::new(),
			recipients: vec![srs_address],
			require_tls: requested,
			..inbound(b"Subject: bounce\r\n\r\nfailed\r\n")
		};
		sink(dir.path())
			.with_srs(Srs::new(secret), "relay.example")
			.deliver(bounce)
			.expect("routed");
		let entries = queued(dir.path());
		assert_eq!(entries.len(), 1);
		assert_eq!(
			entries[0].envelope.recipients,
			["origsender@origin.example"]
		);
		assert_eq!(entries[0].envelope.require_tls, requested);
	}
}
