//! A writer waiting for the admission lock of its account leaves the runtime
//! worker to other tasks: delivery, APPEND, COPY, MOVE and the Sent copy.

use super::*;
use crate::directory_store::DirectoryHandle;
use crate::imap::session::tests::base::{logged_in, text};
use crate::smtp::session::AcceptedMessage;
use crate::smtp::sink::MessageSink;
use crate::storage::LocalDelivery;
use crate::test_support::admission::hold_admission;

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_delivery_waiting_for_admission_leaves_the_worker() {
	let (dir, _) = plain();
	let directory = DirectoryHandle::new(crate::smtp::directory::Directory::new(
		["example.org".to_string()],
		[("alice@example.org".to_string(), "alice".to_string())],
	));
	let delivery = LocalDelivery::new(dir.path(), directory).expect("delivery");
	let accepted = AcceptedMessage {
		reverse_path: "sender@elsewhere.example".into(),
		recipients: vec!["alice@example.org".into()],
		data: message("1", "Plan", ""),
		require_tls: false,
		mailbox: None,
		tlsrpt_verified: false,
		sender_verified: false,
		no_dsn: Vec::new(),
	};
	let holder = hold_admission(dir.path(), "alice");
	tokio::spawn(async move { delivery.deliver(accepted).expect("deliver") })
		.await
		.expect("task");
	assert!(holder.a_task_ran());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn an_append_waiting_for_admission_leaves_the_worker() {
	let (dir, _) = plain();
	let mut session = logged_in(dir.path());
	let raw = message("1", "Plan", "");
	session.command_line(&format!("a2 APPEND INBOX {{{}}}", raw.len()));
	let holder = hold_admission(dir.path(), "alice");
	let reply = tokio::spawn(async move { text(&session.literal_done(&raw)) })
		.await
		.expect("task");
	assert!(reply.contains("a2 OK"), "{reply}");
	assert!(holder.a_task_ran());
}

/// A session with one message selected in INBOX runs `command`, which takes it
/// to `Other`, while the admission lock is held.
async fn waits_to(command: &'static str) {
	let (dir, crypto) = plain();
	append(dir.path(), &message("1", "Plan", ""), &crypto);
	mailbox::create(dir.path(), "alice", "Other").expect("create");
	let mut session = logged_in(dir.path());
	session.command_line("a2 SELECT INBOX");
	let holder = hold_admission(dir.path(), "alice");
	let reply = tokio::spawn(async move { text(&session.command_line(command)) })
		.await
		.expect("task");
	assert!(reply.contains("a3 OK"), "{reply}");
	assert!(holder.a_task_ran());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_copy_waiting_for_admission_leaves_the_worker() {
	waits_to("a3 COPY 1 Other").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_move_waiting_for_admission_leaves_the_worker() {
	waits_to("a3 MOVE 1 Other").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_sent_copy_waiting_for_admission_leaves_the_worker() {
	let (dir, crypto) = plain();
	let holder = hold_admission(dir.path(), "alice");
	let path = dir.path().to_path_buf();
	tokio::spawn(async move {
		let raw = message("1", "Plan", "");
		crate::storage::save_sent::store_copy(&path, "alice", &raw, "<1@x>", &crypto, None)
			.expect("stored");
	})
	.await
	.expect("task");
	assert!(holder.a_task_ran());
}
