//! Tests for admin-configured external forwarding (account-level redirects).

use super::*;

fn directory_with_forward(targets: Vec<String>, keep_local: bool) -> DirectoryHandle {
	DirectoryHandle::new(
		crate::smtp::directory::Directory::new(
			["example.org".to_string()],
			[("alice@example.org".to_string(), "alice".to_string())],
		)
		.with_forwards([("alice".to_string(), (targets, keep_local))]),
	)
}

fn message_from(sender: &str, data: &[u8]) -> AcceptedMessage {
	AcceptedMessage {
		reverse_path: sender.into(),
		recipients: vec!["alice@example.org".to_string()],
		data: data.to_vec(),
		require_tls: false,
		mailbox: None,
		tlsrpt_verified: false,
		sender_verified: false,
		no_dsn: Vec::new(),
	}
}

fn inbox_count(root: &std::path::Path, account: &str) -> usize {
	fs::read_dir(root.join("accounts").join(account).join("new"))
		.map(|entries| {
			entries
				.flatten()
				.filter(|entry| entry.path().extension().is_some_and(|ext| ext == "eml"))
				.count()
		})
		.unwrap_or(0)
}

const BODY: &[u8] = b"Subject: hi\r\n\r\nbody\r\n";

#[test]
fn forwards_and_keeps_local_copy() {
	let dir = tempfile::tempdir().expect("tempdir");
	let delivery = LocalDelivery::new(
		dir.path(),
		directory_with_forward(vec!["ext@other.example".to_string()], true),
	)
	.expect("delivery");
	let out = delivery
		.deliver_routed(&message_from("s@x.example", BODY), None)
		.expect("deliver");
	assert_eq!(
		out.redirects,
		vec![Redirect {
			to: "ext@other.example".to_string(),
			delivered_to: "alice@example.org".to_string(),
		}]
	);
	// keep_local = true keeps the INBOX copy.
	assert_eq!(inbox_count(dir.path(), "alice"), 1);
}

#[test]
fn pure_forward_skips_local_copy() {
	let dir = tempfile::tempdir().expect("tempdir");
	let delivery = LocalDelivery::new(
		dir.path(),
		directory_with_forward(vec!["ext@other.example".to_string()], false),
	)
	.expect("delivery");
	let out = delivery
		.deliver_routed(&message_from("s@x.example", BODY), None)
		.expect("deliver");
	assert_eq!(
		out.redirects,
		vec![Redirect {
			to: "ext@other.example".to_string(),
			delivered_to: "alice@example.org".to_string(),
		}]
	);
	// keep_local = false stores no local copy (pure forwarding).
	assert_eq!(inbox_count(dir.path(), "alice"), 0);
}

#[test]
fn never_forwards_a_bounce() {
	let dir = tempfile::tempdir().expect("tempdir");
	let delivery = LocalDelivery::new(
		dir.path(),
		directory_with_forward(vec!["ext@other.example".to_string()], false),
	)
	.expect("delivery");
	// Null reverse-path (a bounce): never forward (loop risk); deliver locally.
	let out = delivery
		.deliver_routed(&message_from("", BODY), None)
		.expect("deliver");
	assert!(out.redirects.is_empty());
	assert_eq!(inbox_count(dir.path(), "alice"), 1);
}

#[test]
fn stops_a_looping_message() {
	let dir = tempfile::tempdir().expect("tempdir");
	let delivery = LocalDelivery::new(
		dir.path(),
		directory_with_forward(vec!["ext@other.example".to_string()], false),
	)
	.expect("delivery");
	// A message that has already crossed too many hops is not forwarded.
	let mut data = Vec::new();
	for _ in 0..(MAX_FORWARD_HOPS + 1) {
		data.extend_from_slice(b"Received: from a by b\r\n");
	}
	data.extend_from_slice(b"Subject: loop\r\n\r\nbody\r\n");
	let out = delivery
		.deliver_routed(&message_from("s@x.example", &data), None)
		.expect("deliver");
	assert!(out.redirects.is_empty(), "looping message must not forward");
	// keep_local=false but the loop guard fired, so it is delivered locally
	// rather than dropped (fail safe).
	assert_eq!(inbox_count(dir.path(), "alice"), 1);
}

#[test]
fn counts_received_hops() {
	assert_eq!(received_hops(b"Subject: x\r\n\r\nbody"), 0);
	assert_eq!(
		received_hops(b"Received: a\r\nReceived: b\r\nSubject: x\r\n\r\nbody"),
		2
	);
	// Received tokens in the body are not counted.
	assert_eq!(received_hops(b"Subject: x\r\n\r\nReceived: nope"), 0);
}

#[test]
fn multi_target_alias_delivers_to_every_member() {
	let dir = tempfile::tempdir().expect("tempdir");
	let directory = DirectoryHandle::new(
		crate::smtp::directory::Directory::new(
			["example.org".to_string()],
			[
				("alice@example.org".to_string(), "alice".to_string()),
				("bob@example.org".to_string(), "bob".to_string()),
			],
		)
		.with_aliases([(
			"team@example.org".to_string(),
			crate::smtp::directory::AliasSpec {
				members: vec![
					"alice@example.org".to_string(),
					"bob@example.org".to_string(),
				],
				senders: Vec::new(),
				hidden: true,
				list_id: None,
			},
		)]),
	);
	let delivery = LocalDelivery::new(dir.path(), directory).expect("delivery");
	let message = AcceptedMessage {
		reverse_path: "sender@elsewhere.example".into(),
		recipients: vec!["team@example.org".to_string()],
		data: BODY.to_vec(),
		require_tls: false,
		mailbox: None,
		tlsrpt_verified: false,
		sender_verified: false,
		no_dsn: Vec::new(),
	};
	delivery.deliver(message).expect("deliver to alias");
	// Both members received exactly one copy.
	assert_eq!(inbox_count(dir.path(), "alice"), 1);
	assert_eq!(inbox_count(dir.path(), "bob"), 1);
}

#[test]
fn mailing_list_prepends_list_headers() {
	let dir = tempfile::tempdir().expect("tempdir");
	let directory = DirectoryHandle::new(
		crate::smtp::directory::Directory::new(
			["example.org".to_string()],
			[("alice@example.org".to_string(), "alice".to_string())],
		)
		.with_aliases([(
			"announce@example.org".to_string(),
			crate::smtp::directory::AliasSpec {
				members: vec!["alice@example.org".to_string()],
				senders: Vec::new(),
				hidden: true,
				list_id: Some("announce.example.org".to_string()),
			},
		)]),
	);
	let delivery = LocalDelivery::new(dir.path(), directory).expect("delivery");
	let message = AcceptedMessage {
		reverse_path: "sender@elsewhere.example".into(),
		recipients: vec!["announce@example.org".to_string()],
		data: BODY.to_vec(),
		require_tls: false,
		mailbox: None,
		tlsrpt_verified: false,
		sender_verified: false,
		no_dsn: Vec::new(),
	};
	delivery.deliver(message).expect("deliver to list");
	let files = fs::read_dir(dir.path().join("accounts").join("alice").join("new"))
		.expect("inbox")
		.map(|e| e.expect("entry").path())
		.filter(|path| path.extension().is_some_and(|ext| ext == "eml"))
		.collect::<Vec<_>>();
	assert_eq!(files.len(), 1);
	let body = std::fs::read_to_string(&files[0]).expect("read");
	assert!(body.contains("List-Id: <announce.example.org>"), "{body}");
	assert!(body.contains("List-Unsubscribe:"), "{body}");
}

/// alice's message coming back from the forward target: it already names
/// her address in `Delivered-To`.
const RETURNED: &[u8] =
	b"Delivered-To: ext@other.example\r\nDelivered-To: Alice@Example.org\r\nSubject: hi\r\n\r\nbody\r\n";

#[test]
fn a_message_that_comes_back_to_a_forwarding_address_is_refused_as_a_loop() {
	for keep_local in [true, false] {
		let dir = tempfile::tempdir().expect("tempdir");
		let delivery = LocalDelivery::new(
			dir.path(),
			directory_with_forward(vec!["ext@other.example".to_string()], keep_local),
		)
		.expect("delivery");
		let out = delivery
			.deliver_routed(&message_from("s@x.example", RETURNED), None)
			.expect("deliver");
		assert!(out.redirects.is_empty(), "not forwarded again");
		assert_eq!(out.looped, vec!["alice@example.org".to_string()]);
		assert_eq!(inbox_count(dir.path(), "alice"), 0, "nor stored");
	}
}

#[test]
fn a_sieve_redirect_loops_the_same_way() {
	let dir = tempfile::tempdir().expect("tempdir");
	let delivery =
		LocalDelivery::new(dir.path(), directory_with_forward(Vec::new(), true)).expect("delivery");
	let account = dir.path().join("accounts").join("alice");
	fs::create_dir_all(&account).expect("mkdir");
	fs::write(
		account.join("filter.sieve"),
		"redirect \"ext@other.example\";",
	)
	.expect("filter");
	let out = delivery
		.deliver_routed(&message_from("s@x.example", RETURNED), None)
		.expect("deliver");
	assert!(out.redirects.is_empty());
	assert_eq!(out.looped, vec!["alice@example.org".to_string()]);
}

#[test]
fn without_a_forward_an_earlier_delivered_to_is_no_loop() {
	let dir = tempfile::tempdir().expect("tempdir");
	let delivery =
		LocalDelivery::new(dir.path(), directory_with_forward(Vec::new(), true)).expect("delivery");
	let out = delivery
		.deliver_routed(&message_from("s@x.example", RETURNED), None)
		.expect("deliver");
	assert!(out.looped.is_empty());
	assert_eq!(inbox_count(dir.path(), "alice"), 1);
}

fn junk_count(root: &std::path::Path, account: &str) -> usize {
	fs::read_dir(
		root.join("accounts")
			.join(account)
			.join("folders")
			.join("Junk")
			.join("new"),
	)
	.map(|entries| {
		entries
			.flatten()
			.filter(|entry| entry.file_name().to_string_lossy().ends_with(".eml"))
			.count()
	})
	.unwrap_or(0)
}

#[test]
fn a_message_preset_to_junk_is_not_forwarded_by_the_account() {
	let dir = tempfile::tempdir().expect("tempdir");
	let delivery = LocalDelivery::new(
		dir.path(),
		directory_with_forward(vec!["ext@other.example".to_string()], false),
	)
	.expect("delivery");
	let out = delivery
		.deliver_routed(&message_from("s@x.example", BODY), Some("Junk"))
		.expect("deliver");
	// The preset copy is stored in Junk and nothing is returned to forward,
	// even though this account forwards with no local copy kept.
	assert_eq!(junk_count(dir.path(), "alice"), 1);
	assert!(out.redirects.is_empty(), "redirects: {:?}", out.redirects);
}
