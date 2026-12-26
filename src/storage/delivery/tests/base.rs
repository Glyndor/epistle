use super::*;

pub(in super::super) fn directory() -> DirectoryHandle {
	DirectoryHandle::new(crate::smtp::directory::Directory::new(
		["example.org".to_string()],
		[
			("alice@example.org".to_string(), "alice".to_string()),
			("also-alice@example.org".to_string(), "alice".to_string()),
			("bob@example.org".to_string(), "bob".to_string()),
		],
	))
}

pub(in super::super) fn message(recipients: &[&str]) -> AcceptedMessage {
	AcceptedMessage {
		reverse_path: "sender@elsewhere.example".into(),
		recipients: recipients.iter().map(|r| r.to_string()).collect(),
		data: b"Subject: hi\r\n\r\nbody\r\n".to_vec(),
		require_tls: false,
		mailbox: None,
		tlsrpt_verified: false,
		sender_verified: false,
		no_dsn: Vec::new(),
	}
}

fn list_inbox(root: &std::path::Path, account: &str) -> Vec<PathBuf> {
	let dir = root.join("accounts").join(account).join("new");
	match fs::read_dir(dir) {
		Ok(entries) => entries
			.map(|e| e.expect("entry").path())
			.filter(|path| path.extension().is_some_and(|ext| ext == "eml"))
			.collect(),
		Err(_) => Vec::new(),
	}
}

#[test]
fn delivers_one_copy_per_account() {
	let dir = tempfile::tempdir().expect("tempdir");
	let delivery = LocalDelivery::new(dir.path(), directory()).expect("create delivery");

	delivery
		.deliver(message(&[
			"alice@example.org",
			"also-alice@example.org",
			"bob@example.org",
		]))
		.expect("delivery succeeds");

	// Two addresses for alice still mean one copy.
	assert_eq!(list_inbox(dir.path(), "alice").len(), 1);
	assert_eq!(list_inbox(dir.path(), "bob").len(), 1);
}

#[test]
fn delivered_file_contains_message_data() {
	let dir = tempfile::tempdir().expect("tempdir");
	let delivery = LocalDelivery::new(dir.path(), directory()).expect("create delivery");
	delivery
		.deliver(message(&["alice@example.org"]))
		.expect("delivery succeeds");

	let files = list_inbox(dir.path(), "alice");
	let content = fs::read(&files[0]).expect("read delivered file");
	assert_eq!(
		content,
		b"Return-Path: <sender@elsewhere.example>\r\nDelivered-To: alice@example.org\r\n\
			  Subject: hi\r\n\r\nbody\r\n"
	);
}

fn folder_count(root: &std::path::Path, account: &str, mailbox: &str) -> usize {
	fs::read_dir(
		root.join("accounts")
			.join(account)
			.join("folders")
			.join(mailbox)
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

fn write_filter(root: &std::path::Path, account: &str, script: &str) {
	let dir = root.join("accounts").join(account);
	fs::create_dir_all(&dir).expect("mkdir");
	fs::write(dir.join("filter.sieve"), script).expect("write filter");
}

#[test]
fn sieve_filter_files_into_chosen_folder() {
	let dir = tempfile::tempdir().expect("tempdir");
	let delivery = LocalDelivery::new(dir.path(), directory()).expect("delivery");
	write_filter(
		dir.path(),
		"alice",
		"if header :contains \"Subject\" \"hi\" { fileinto \"Filed\"; }",
	);
	delivery
		.deliver(message(&["alice@example.org"]))
		.expect("deliver");
	assert_eq!(folder_count(dir.path(), "alice", "Filed"), 1);
	assert!(list_inbox(dir.path(), "alice").is_empty());
}

#[test]
fn sieve_imap4flags_writes_flag_sidecar() {
	let dir = tempfile::tempdir().expect("tempdir");
	let delivery = LocalDelivery::new(dir.path(), directory()).expect("delivery");
	write_filter(dir.path(), "alice", "addflag \"\\\\Seen\"; keep;");
	delivery
		.deliver(message(&["alice@example.org"]))
		.expect("deliver");
	// The delivered message carries a .flags sidecar with \Seen.
	let new_dir = dir.path().join("accounts").join("alice").join("new");
	let sidecar = fs::read_dir(&new_dir)
		.expect("new dir")
		.map(|e| e.expect("entry").path())
		.find(|p| p.extension().is_some_and(|ext| ext == "flags"))
		.expect("flags sidecar written");
	let body = fs::read_to_string(sidecar).expect("read sidecar");
	// The sidecar keeps the legacy wire shape: a bare lowercase token
	// for system flags, so old readers see no format drift.
	assert!(body.contains("\"seen\""), "{body}");
}

#[test]
fn sieve_discard_drops_the_message() {
	let dir = tempfile::tempdir().expect("tempdir");
	let delivery = LocalDelivery::new(dir.path(), directory()).expect("delivery");
	write_filter(dir.path(), "alice", "discard;");
	delivery
		.deliver(message(&["alice@example.org"]))
		.expect("deliver");
	assert!(list_inbox(dir.path(), "alice").is_empty());
	assert_eq!(folder_count(dir.path(), "alice", "Filed"), 0);
}

#[test]
fn invalid_filter_falls_back_to_inbox() {
	let dir = tempfile::tempdir().expect("tempdir");
	let delivery = LocalDelivery::new(dir.path(), directory()).expect("delivery");
	// A syntactically broken script must not drop mail.
	write_filter(dir.path(), "alice", "if header { oops");
	delivery
		.deliver(message(&["alice@example.org"]))
		.expect("deliver");
	assert_eq!(list_inbox(dir.path(), "alice").len(), 1);
}

#[test]
fn quarantine_hint_overrides_sieve() {
	let dir = tempfile::tempdir().expect("tempdir");
	let delivery = LocalDelivery::new(dir.path(), directory()).expect("delivery");
	write_filter(dir.path(), "alice", "fileinto \"Filed\";");
	let mut msg = message(&["alice@example.org"]);
	msg.recipients = vec!["alice@example.org".to_string()];
	// An explicit hint (e.g. spam quarantine) wins over the user filter.
	delivery
		.deliver_routed(&msg, Some("Rejects"))
		.expect("deliver");
	assert_eq!(folder_count(dir.path(), "alice", "Rejects"), 1);
	assert_eq!(folder_count(dir.path(), "alice", "Filed"), 0);
}

#[test]
fn a_message_preset_to_junk_is_not_moved_redirected_or_answered_by_sieve() {
	let dir = tempfile::tempdir().expect("tempdir");
	let delivery = LocalDelivery::new(dir.path(), directory()).expect("delivery");
	write_filter(
		dir.path(),
		"alice",
		"require \"vacation\";\nfileinto \"INBOX\";\nredirect \"eve@elsewhere.example\";\nvacation :days 1 \"away\";",
	);
	let out = delivery
		.deliver_routed(&message(&["alice@example.org"]), Some("Junk"))
		.expect("deliver");
	// The preset folder wins over the filter's fileinto "INBOX".
	assert_eq!(folder_count(dir.path(), "alice", "Junk"), 1);
	assert!(list_inbox(dir.path(), "alice").is_empty());
	// Nothing is redirected, no autoreply is queued, and no reject or loop
	// outcome is reported: the preset copy is the whole of the delivery.
	assert!(out.redirects.is_empty(), "redirects: {:?}", out.redirects);
	assert!(out.replies.is_empty(), "replies were queued");
	assert!(out.refused.is_empty(), "refused: {:?}", out.refused);
	assert!(out.looped.is_empty(), "looped: {:?}", out.looped);
}

#[test]
fn unresolvable_recipient_fails_delivery() {
	let dir = tempfile::tempdir().expect("tempdir");
	let delivery = LocalDelivery::new(dir.path(), directory()).expect("create delivery");
	let result = delivery.deliver(message(&["stranger@example.org"]));
	assert!(result.is_err());
	assert!(list_inbox(dir.path(), "alice").is_empty());
}

#[test]
fn empty_recipient_list_fails_delivery() {
	let dir = tempfile::tempdir().expect("tempdir");
	let delivery = LocalDelivery::new(dir.path(), directory()).expect("create delivery");
	assert!(delivery.deliver(message(&[])).is_err());
}

#[test]
fn tmp_leftovers_are_not_visible_in_inbox() {
	let dir = tempfile::tempdir().expect("tempdir");
	let delivery = LocalDelivery::new(dir.path(), directory()).expect("create delivery");
	delivery
		.deliver(message(&["alice@example.org"]))
		.expect("delivery succeeds");
	// Simulate a crashed write.
	fs::write(dir.path().join("accounts/alice/tmp/crash.eml"), b"partial").expect("write tmp");
	assert_eq!(list_inbox(dir.path(), "alice").len(), 1);
}

#[test]
fn final_delivery_admission_includes_the_stored_trace_headers() {
	let message = AcceptedMessage {
		reverse_path: "alice@sender.example".to_string(),
		recipients: vec!["bob@example.org".to_string()],
		no_dsn: Vec::new(),
		data: b"Subject: hi\r\n\r\nbody\r\n".to_vec(),
		require_tls: false,
		mailbox: None,
		tlsrpt_verified: false,
		sender_verified: false,
	};
	let bytes = super::super::trace::final_copy(
		&message.reverse_path,
		&message.recipients[0],
		&[],
		&message.data,
	)
	.len() as u64;
	let directory =
		crate::directory_store::DirectoryHandle::new(crate::smtp::directory::Directory::new(
			["example.org".to_string()],
			[("bob@example.org".to_string(), "bob".to_string())],
		));
	let exact_root = tempfile::tempdir().expect("exact store");
	let exact = LocalDelivery::new(exact_root.path(), directory.clone())
		.expect("local delivery")
		.with_quota(bytes);
	assert!(exact.deliver(message.clone()).is_ok());
	let smaller_root = tempfile::tempdir().expect("smaller store");
	let smaller = LocalDelivery::new(smaller_root.path(), directory)
		.expect("local delivery")
		.with_quota(bytes - 1);
	assert!(matches!(
		smaller.deliver(message),
		Err(SinkError::MailboxFull(_))
	));
}

#[test]
fn a_storage_error_releases_final_copy_admission() {
	let root = tempfile::tempdir().expect("mail store");
	let sink = LocalDelivery::new(root.path(), directory()).expect("local delivery");
	crate::imap::mailbox::ensure_defaults(root.path(), "bob").expect("mailboxes");
	let tmp = root.path().join("accounts/bob/tmp");
	fs::remove_dir(&tmp).expect("remove staging directory");
	fs::write(&tmp, b"occupied").expect("staging file");
	let copy = message(&["bob@example.org"]);
	assert!(matches!(
		sink.deliver(copy.clone()),
		Err(SinkError::Unavailable(_))
	));
	fs::remove_file(&tmp).expect("remove staging file");
	assert!(sink.deliver(copy).is_ok());
	assert_eq!(list_inbox(root.path(), "bob").len(), 1);
}

#[test]
fn a_sieve_envelope_test_sees_only_the_recipients_that_reached_the_account() {
	let dir = tempfile::tempdir().expect("tempdir");
	let delivery = LocalDelivery::new(dir.path(), directory()).expect("delivery");
	write_filter(
		dir.path(),
		"alice",
		"require [\"envelope\", \"fileinto\"];\nif envelope :contains \"to\" \"bob@\" {\n\tfileinto \"leak\";\n}\nif envelope :contains \"to\" \"alice@\" {\n\tfileinto \"own\";\n}",
	);
	// Bob is a blind recipient of the same transaction: alice's script must not see him.
	delivery
		.deliver_routed(&message(&["alice@example.org", "bob@example.org"]), None)
		.expect("deliver");
	assert_eq!(folder_count(dir.path(), "alice", "leak"), 0);
	assert_eq!(folder_count(dir.path(), "alice", "own"), 1);
}

#[test]
fn a_sieve_envelope_test_names_an_alias_as_the_sender_wrote_it_through_a_domain_alias() {
	let dir = tempfile::tempdir().expect("tempdir");
	let directory = DirectoryHandle::new(
		crate::smtp::directory::Directory::new(
			["example.org".to_string()],
			[
				("alice@example.org".to_string(), "alice".to_string()),
				("bob@example.org".to_string(), "bob".to_string()),
			],
		)
		.with_domain_aliases([("alias.example".to_string(), "example.org".to_string())])
		.with_aliases([(
			"team@example.org".to_string(),
			crate::smtp::directory::AliasSpec {
				members: vec!["alice@example.org".into(), "bob@example.org".into()],
				senders: Vec::new(),
				hidden: false,
				list_id: None,
			},
		)]),
	);
	let delivery = LocalDelivery::new(dir.path(), directory).expect("delivery");
	write_filter(
		dir.path(),
		"alice",
		"require [\"envelope\", \"fileinto\"];\nif envelope :is \"to\" \"team@alias.example\" {\n\tfileinto \"team\";\n}",
	);
	delivery
		.deliver_routed(&message(&["team@alias.example"]), None)
		.expect("deliver");
	assert_eq!(folder_count(dir.path(), "alice", "team"), 1);
}

#[test]
fn a_bounce_to_an_account_whose_rule_rejects_is_refused_with_the_reason() {
	let dir = tempfile::tempdir().expect("tempdir");
	write_filter(dir.path(), "alice", "reject \"no thanks\";");
	let delivery = LocalDelivery::new(dir.path(), directory()).expect("delivery");
	let mut bounce = message(&["alice@example.org"]);
	bounce.reverse_path = String::new();
	let delivered = delivery.deliver_routed(&bounce, None).expect("deliver");
	// Nothing is stored, and the refusal names the recipient and its reason.
	assert_eq!(list_inbox(dir.path(), "alice").len(), 0);
	assert_eq!(
		delivered.refused,
		vec![Refusal {
			recipients: vec!["alice@example.org".to_string()],
			reason: Some("no thanks".to_string()),
		}]
	);
}

#[test]
fn a_delivery_counts_for_the_admission_checks_that_follow_it() {
	use crate::smtp::quota::{MailboxQuota, UsageMemo};
	let root = tempfile::tempdir().expect("mail store");
	let stored = message(&["bob@example.org"]);
	// The limit is what one delivery of this message takes on disk, its trace
	// fields included: a delivery elsewhere measures it.
	let elsewhere = tempfile::tempdir().expect("mail store");
	LocalDelivery::new(elsewhere.path(), self::directory())
		.expect("local delivery")
		.deliver(message(&["bob@example.org"]))
		.expect("delivery succeeds");
	let size = crate::imap::mailbox::account_usage(
		elsewhere.path(),
		"bob",
		&crate::storage::crypto::MessageCrypto::disabled(),
	);
	let directory = DirectoryHandle::new(
		crate::smtp::directory::Directory::new(
			["example.org".to_string()],
			[("bob@example.org".to_string(), "bob".to_string())],
		)
		.with_account_quotas([("bob".to_string(), size)]),
	);
	// The usage read here is kept for a few seconds, as a session's
	// admission check keeps it; the delivery that follows must count in it.
	let quota = MailboxQuota::on_disk(
		root.path().to_path_buf(),
		crate::storage::crypto::MessageCrypto::disabled(),
		crate::imap::session::DEFAULT_QUOTA_BYTES,
	);
	assert!(!quota.is_full(&directory.current(), "bob", &mut UsageMemo::new()));
	let delivery = LocalDelivery::new(root.path(), directory.clone()).expect("local delivery");
	delivery.deliver(stored).expect("delivery succeeds");
	assert!(quota.is_full(&directory.current(), "bob", &mut UsageMemo::new()));
}
