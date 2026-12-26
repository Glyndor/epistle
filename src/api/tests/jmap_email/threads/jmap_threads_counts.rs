//! The counts of a mailbox (RFC 8621 section 2): emails are counted one by
//! one, threads once each, and a thread is unread while one of its emails is.

use super::super::jmap_email_create::app;
use super::jmap_threads::{call, store};
use axum::Router;
use serde_json::{Value, json};

async fn inbox_of(app: &Router) -> Value {
	let got = call(app, "Mailbox/get", json!({"ids": ["INBOX"]})).await;
	got["list"][0].clone()
}

async fn mark_seen(app: &Router, id: &str) {
	let got = call(
		app,
		"Email/set",
		json!({"update": {id.to_string(): {"keywords": {"$seen": true}}}}),
	)
	.await;
	assert!(got["updated"].is_object(), "{got}");
}

#[tokio::test]
async fn unread_emails_are_counted_apart_from_unread_threads() {
	let (dir, app) = app();
	store(dir.path(), "1", "Plan", "");
	store(dir.path(), "2", "Invoice", "");
	store(dir.path(), "3", "Re: Plan", "<1@x>");

	let inbox = inbox_of(&app).await;
	assert_eq!(inbox["totalEmails"], 3, "{inbox}");
	assert_eq!(inbox["unreadEmails"], 3, "{inbox}");
	assert_eq!(inbox["totalThreads"], 2, "{inbox}");
	assert_eq!(inbox["unreadThreads"], 2, "{inbox}");
}

#[tokio::test]
async fn a_seen_reply_leaves_its_thread_unread_while_the_root_is_not_seen() {
	let (dir, app) = app();
	store(dir.path(), "1", "Plan", "");
	let reply = store(dir.path(), "3", "Re: Plan", "<1@x>");
	mark_seen(&app, &reply).await;

	let inbox = inbox_of(&app).await;
	assert_eq!(inbox["totalEmails"], 2, "{inbox}");
	assert_eq!(inbox["unreadEmails"], 1, "{inbox}");
	assert_eq!(inbox["totalThreads"], 1, "{inbox}");
	assert_eq!(inbox["unreadThreads"], 1, "{inbox}");

	let other = store(dir.path(), "2", "Invoice", "");
	mark_seen(&app, &other).await;
	let inbox = inbox_of(&app).await;
	assert_eq!(inbox["totalEmails"], 3, "{inbox}");
	assert_eq!(inbox["unreadEmails"], 1, "{inbox}");
	assert_eq!(inbox["totalThreads"], 2, "{inbox}");
	assert_eq!(inbox["unreadThreads"], 1, "{inbox}");
}
