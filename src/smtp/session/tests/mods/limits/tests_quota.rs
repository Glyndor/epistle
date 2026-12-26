//! SMTP enforces the mailbox quota of local recipients: a full mailbox is
//! refused at RCPT TO for that recipient only, and a message that would
//! overfill one is refused whole only when no recipient can take it.

use std::collections::HashMap;
use std::sync::Mutex;

use super::tests_basic::reply_code;
use super::*;

/// bob and carol each have a 100-byte quota; `usage` says what they store.
fn session(usage: HashMap<&'static str, u64>) -> Session {
	let directory = Directory::new(
		["example.org".to_string()],
		[
			("bob@example.org".to_string(), "bob".to_string()),
			("carol@example.org".to_string(), "carol".to_string()),
		],
	)
	.with_account_quotas([("bob".to_string(), 100), ("carol".to_string(), 100)]);
	let usage = Mutex::new(usage);
	let quota = crate::smtp::quota::MailboxQuota::new(
		move |account| {
			usage
				.lock()
				.expect("usage")
				.get(account)
				.copied()
				.unwrap_or(0)
		},
		1 << 30,
	);
	let mut session = Session::new("mx.example.org")
		.with_directory(Arc::new(directory))
		.with_quota(Arc::new(quota));
	session.command_line("EHLO client.example.net");
	session
}

fn reply_line(action: &Action) -> String {
	match action {
		Action::Continue(reply) | Action::Deliver(reply, _) => reply.to_string(),
		_ => String::new(),
	}
}

/// Send `body` as DATA after MAIL FROM and the given RCPT TOs.
fn transaction(session: &mut Session, recipients: &[&str], body: &[u8]) -> Action {
	session.command_line("MAIL FROM:<alice@sender.example>");
	for recipient in recipients {
		assert_eq!(
			reply_code(&session.command_line(&format!("RCPT TO:<{recipient}>"))),
			250
		);
	}
	session.command_line("DATA");
	assert_eq!(session.data_line(body), None);
	session.data_line(b".").expect("final action")
}

#[test]
fn a_full_mailbox_is_refused_at_rcpt_for_that_recipient_only() {
	let mut session = session(HashMap::from([("bob", 100)]));
	session.command_line("MAIL FROM:<alice@sender.example>");

	let bob = session.command_line("RCPT TO:<bob@example.org>");
	let carol = session.command_line("RCPT TO:<carol@example.org>");

	assert_eq!(reply_line(&bob), "452 4.2.2 mailbox full\r\n");
	assert_eq!(reply_code(&carol), 250);
}

#[test]
fn a_message_that_overfills_one_mailbox_goes_to_the_others_with_a_dsn() {
	let mut session = session(HashMap::from([("bob", 90)]));

	let action = transaction(
		&mut session,
		&["bob@example.org", "carol@example.org"],
		&[b'x'; 40],
	);

	let Action::Deliver(reply, message) = action else {
		panic!("expected delivery, got {}", reply_line(&action));
	};
	assert_eq!(reply.code(), 250);
	assert_eq!(message.recipients, vec!["carol@example.org".to_string()]);
	let reports = session.take_quota_reports();
	assert_eq!(reports.len(), 1, "one DSN for bob");
	assert_eq!(
		reports[0].recipients,
		vec!["alice@sender.example".to_string()]
	);
	let body = String::from_utf8_lossy(&reports[0].data);
	assert!(
		body.contains(
			"Final-Recipient: rfc822; bob@example.org\r\nAction: failed\r\nStatus: 5.2.2"
		),
		"{body}"
	);
	assert!(session.take_quota_reports().is_empty(), "taken once");
}

#[test]
fn a_message_that_overfills_every_mailbox_is_refused() {
	let mut session = session(HashMap::from([("bob", 90), ("carol", 99)]));

	let action = transaction(
		&mut session,
		&["bob@example.org", "carol@example.org"],
		&[b'x'; 40],
	);

	// Temporary like the answer at RCPT, so the sender retries (RFC 3463).
	assert_eq!(reply_line(&action), "452 4.2.2 mailbox full\r\n");
	assert!(session.take_quota_reports().is_empty());
}

#[test]
fn an_authenticated_submission_to_a_full_local_mailbox_is_refused_too() {
	let mut session = session(HashMap::from([("bob", 100)]));
	// An authenticated sender reaches the same RCPT check: quota does not
	// depend on who sends.
	session.authenticated = Some("carol".to_string());
	assert_eq!(
		reply_code(&session.command_line("MAIL FROM:<carol@example.org>")),
		250
	);
	let bob = session.command_line("RCPT TO:<bob@example.org>");
	assert_eq!(reply_line(&bob), "452 4.2.2 mailbox full\r\n");
}

#[test]
fn rcpt_before_mail_is_a_bad_sequence_whatever_the_address() {
	// RFC 5321 §4.1.4: the order is checked first, so the reply says nothing
	// about whether the mailbox exists or is full.
	let mut session = session(HashMap::from([("bob", 100)]));
	for recipient in ["carol@example.org", "nobody@example.org", "bob@example.org"] {
		let reply = session.command_line(&format!("RCPT TO:<{recipient}>"));
		assert_eq!(
			reply_line(&reply),
			"503 5.5.1 bad sequence of commands\r\n",
			"{recipient}"
		);
	}
}

#[test]
fn a_zero_default_quota_is_unlimited() {
	// carol has no quota of her own; a server default of 0 means no limit.
	let directory = Directory::new(
		["example.org".to_string()],
		[("carol@example.org".to_string(), "carol".to_string())],
	);
	let quota = crate::smtp::quota::MailboxQuota::new(|_| 10, 0);
	let mut session = Session::new("mx.example.org")
		.with_directory(Arc::new(directory))
		.with_quota(Arc::new(quota));
	session.command_line("EHLO client.example.net");
	session.command_line("MAIL FROM:<alice@sender.example>");
	let carol = session.command_line("RCPT TO:<carol@example.org>");
	assert_eq!(reply_line(&carol), "250 2.0.0 ok\r\n");
}

#[test]
fn a_full_mailbox_is_the_same_temporary_answer_at_rcpt_and_after_data() {
	// Bob is already full at RCPT; Carol has room until DATA brings the
	// message. The sender sees one answer for both, and the classifier of
	// the outbound queue reads it as a mailbox that is retried, not bounced.
	let mut full = session(HashMap::from([("bob", 100)]));
	full.command_line("MAIL FROM:<alice@sender.example>");
	let at_rcpt = reply_line(&full.command_line("RCPT TO:<bob@example.org>"));

	let mut filling = session(HashMap::from([("carol", 90)]));
	let after_data = reply_line(&transaction(
		&mut filling,
		&["carol@example.org"],
		&[b'x'; 40],
	));

	assert_eq!(at_rcpt, "452 4.2.2 mailbox full\r\n");
	assert_eq!(after_data, at_rcpt);
	for line in [&at_rcpt, &after_data] {
		let verdict = crate::queue::reply::classify(452, line.get(4..).expect("text").trim());
		assert_eq!(
			verdict.class,
			crate::queue::reply::FailureClass::MailboxFull
		);
		assert!(!verdict.permanent, "a full mailbox is a temporary failure");
	}
}

#[test]
fn the_sink_answers_a_full_mailbox_as_the_session_does() {
	let reply = crate::smtp::sink::SinkError::MailboxFull("bob@example.org".into()).smtp_reply();
	assert_eq!(reply.to_string(), "452 4.2.2 mailbox full\r\n");
}

/// bob and carol each have a 100-byte quota; the usage probe counts its
/// calls and reports that nothing is stored.
fn counted_session() -> (Session, Arc<std::sync::atomic::AtomicUsize>) {
	use std::sync::atomic::{AtomicUsize, Ordering};
	let directory = Directory::new(
		["example.org".to_string()],
		[
			("bob@example.org".to_string(), "bob".to_string()),
			("carol@example.org".to_string(), "carol".to_string()),
		],
	)
	.with_account_quotas([("bob".to_string(), 100), ("carol".to_string(), 100)]);
	let probes = Arc::new(AtomicUsize::new(0));
	let counter = Arc::clone(&probes);
	let quota = crate::smtp::quota::MailboxQuota::new(
		move |_account| {
			counter.fetch_add(1, Ordering::SeqCst);
			0
		},
		1 << 30,
	);
	let mut session = Session::new("mx.example.org")
		.with_directory(Arc::new(directory))
		.with_quota(Arc::new(quota));
	session.command_line("EHLO client.example.net");
	(session, probes)
}

#[test]
fn a_repeated_recipient_reads_the_mailbox_usage_at_most_once() {
	use std::sync::atomic::Ordering;
	let (mut session, probes) = counted_session();
	session.command_line("MAIL FROM:<alice@sender.example>");
	// The first RCPT is accepted. Each repeat is answered 250 and counts as
	// junk, so the junk limit closes the session before 1000 repeats.
	let mut closed = false;
	for _ in 0..1000 {
		match reply_code(&session.command_line("RCPT TO:<bob@example.org>")) {
			250 => {}
			421 => {
				closed = true;
				break;
			}
			other => panic!("unexpected reply {other}"),
		}
	}
	assert!(
		closed,
		"the junk limit closes a client that repeats one recipient"
	);
	let reads = probes.load(Ordering::SeqCst);
	assert!(reads <= 1, "the usage of bob was read {reads} times");
}

#[test]
fn each_mailbox_of_a_transaction_is_read_once_for_all_its_recipients() {
	use std::sync::atomic::Ordering;
	let (mut session, probes) = counted_session();
	session.command_line("MAIL FROM:<alice@sender.example>");
	for recipient in [
		"bob@example.org",
		"carol@example.org",
		"bob@example.org",
		"carol@example.org",
	] {
		assert_eq!(
			reply_code(&session.command_line(&format!("RCPT TO:<{recipient}>"))),
			250
		);
	}
	assert_eq!(probes.load(Ordering::SeqCst), 2);
}

#[test]
fn the_end_of_data_check_reads_each_mailbox_once() {
	use std::sync::atomic::Ordering;
	let (mut session, probes) = counted_session();
	let action = transaction(
		&mut session,
		&["bob@example.org", "carol@example.org"],
		&[b'x'; 40],
	);
	assert!(
		matches!(action, Action::Deliver(..)),
		"{}",
		reply_line(&action)
	);
	assert_eq!(probes.load(Ordering::SeqCst), 2);
}

#[test]
fn a_read_of_the_usage_serves_the_sessions_that_follow_it() {
	use std::sync::atomic::{AtomicUsize, Ordering};
	let directory = Arc::new(
		Directory::new(
			["example.org".to_string()],
			[("bob@example.org".to_string(), "bob".to_string())],
		)
		.with_account_quotas([("bob".to_string(), 100)]),
	);
	let probes = Arc::new(AtomicUsize::new(0));
	let counter = Arc::clone(&probes);
	let quota = Arc::new(crate::smtp::quota::MailboxQuota::new(
		move |_account| {
			counter.fetch_add(1, Ordering::SeqCst);
			0
		},
		1 << 30,
	));
	// Two connections of this process check bob within the window of the
	// kept read: the second one is answered from it, without a scan.
	for _ in 0..2 {
		let mut session = Session::new("mx.example.org")
			.with_directory(Arc::clone(&directory))
			.with_quota(Arc::clone(&quota));
		session.command_line("EHLO client.example.net");
		session.command_line("MAIL FROM:<alice@sender.example>");
		assert_eq!(
			reply_code(&session.command_line("RCPT TO:<bob@example.org>")),
			250
		);
	}
	assert_eq!(probes.load(Ordering::SeqCst), 1);
}

/// bob's usage is read from `usage`, which the test changes between the
/// transactions of one session.
fn shared_usage_session(usage: Arc<Mutex<HashMap<&'static str, u64>>>, cap: usize) -> Session {
	let directory = Directory::new(
		["example.org".to_string()],
		[
			("bob@example.org".to_string(), "bob".to_string()),
			("carol@example.org".to_string(), "carol".to_string()),
		],
	)
	.with_account_quotas([("bob".to_string(), 100), ("carol".to_string(), 100)]);
	let quota = crate::smtp::quota::MailboxQuota::new(
		move |account| {
			usage
				.lock()
				.expect("usage")
				.get(account)
				.copied()
				.unwrap_or(0)
		},
		1 << 30,
	)
	.without_kept_reads();
	let mut session = Session::new("mx.example.org")
		.with_directory(Arc::new(directory))
		.with_quota(Arc::new(quota))
		.with_max_recipients(cap);
	session.command_line("EHLO client.example.net");
	session
}

/// A transaction that is still under the recipient cap is refused for a full
/// mailbox after the cap: the cap answer comes first, as the order says.
#[test]
fn the_recipient_cap_is_answered_before_a_full_mailbox() {
	let usage = Arc::new(Mutex::new(HashMap::from([("bob", 100)])));
	let mut session = shared_usage_session(usage, 1);
	session.command_line("MAIL FROM:<alice@sender.example>");
	assert_eq!(
		reply_code(&session.command_line("RCPT TO:<carol@example.org>")),
		250
	);
	let refusal = reply_line(&session.command_line("RCPT TO:<bob@example.org>"));
	assert!(refusal.starts_with("452 4.5.3 "), "{refusal}");
}

/// With no kept read, a new transaction reads the usage again, so a store made
/// after the previous transaction's RCPT is seen at its DATA.
#[test]
fn a_new_transaction_reads_the_usage_again_after_a_store() {
	let usage = Arc::new(Mutex::new(HashMap::new()));
	let mut session = shared_usage_session(Arc::clone(&usage), 100);
	session.command_line("MAIL FROM:<alice@sender.example>");
	assert_eq!(
		reply_code(&session.command_line("RCPT TO:<bob@example.org>")),
		250
	);
	session.command_line("RSET");
	usage.lock().expect("usage").insert("bob", 60);

	let action = transaction(&mut session, &["bob@example.org"], &[b'x'; 60]);
	assert_eq!(reply_line(&action), "452 4.2.2 mailbox full\r\n");
}
