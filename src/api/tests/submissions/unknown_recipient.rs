//! `EmailSubmission/set` refuses a recipient that cannot be delivered to with
//! `notCreated` of type `invalidRecipients` (RFC 8621 section 7.5), and
//! nothing is queued, stored or delivered.

use super::base::{TOKEN, request_with_body};
use super::*;
use crate::api::tests::send::send_unknown_recipient::{account, state_with};
use crate::storage::FsSpool;
use axum::Router;
use axum::http::StatusCode;
use serde_json::Value;
use std::path::Path;

/// Writes alice's draft and returns its id.
fn draft(dir: &Path) -> String {
	let inbox = dir.join("accounts").join("alice").join("new");
	std::fs::create_dir_all(&inbox).expect("mkdir");
	let id = uuid::Uuid::now_v7();
	std::fs::write(
		inbox.join(format!("{id}.eml")),
		b"From: alice@example.org\r\nTo: ghost@example.org\r\nSubject: hi\r\n\r\nbody\r\n",
	)
	.expect("write");
	id.to_string()
}

/// Every `.eml` under alice's folders, the draft included.
fn alice_messages(dir: &Path) -> usize {
	fn walk(path: &Path, count: &mut usize) {
		for entry in std::fs::read_dir(path).into_iter().flatten().flatten() {
			let path = entry.path();
			if path.is_dir() {
				walk(&path, count);
			} else if path.extension().is_some_and(|ext| ext == "eml") {
				*count += 1;
			}
		}
	}
	let mut count = 0;
	walk(&dir.join("accounts").join("alice"), &mut count);
	count
}

/// Submits the draft to `recipients` and returns the status and the
/// `notCreated` entry for `s1`, or `null` when it was created.
async fn submit(app: &Router, email_id: &str, recipients: &[&str]) -> (StatusCode, Value) {
	let rcpt_to: Vec<Value> = recipients
		.iter()
		.map(|address| serde_json::json!({ "email": address }))
		.collect();
	let request = serde_json::json!({
		"using": ["urn:ietf:params:jmap:submission"],
		"methodCalls": [["EmailSubmission/set", {
			"accountId": "alice",
			"create": { "s1": {
				"emailId": email_id,
				"envelope": {"mailFrom": {"email": "alice@example.org"}, "rcptTo": rcpt_to},
			} },
		}, "c1"]],
	});
	let (status, body) = request_with_body(
		app,
		"POST",
		"/jmap/api",
		Some(TOKEN.as_str()),
		Some(request),
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{body}");
	let refusal = body["methodResponses"][0][1]["notCreated"]["s1"].clone();
	(status, refusal)
}

fn queued(dir: &Path) -> usize {
	FsSpool::open(dir)
		.expect("spool")
		.list()
		.expect("list")
		.len()
}

#[tokio::test]
async fn an_unknown_local_recipient_is_invalid_recipients() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = draft(dir.path());
	let app = router(state_with(
		dir.path(),
		&["example.org"],
		vec![account("alice", "example.org", None)],
	));

	let (_, refusal) = submit(&app, &id, &["ghost@example.org"]).await;

	assert_eq!(refusal["type"], "invalidRecipients", "{refusal}");
	assert_eq!(
		refusal["invalidRecipients"],
		serde_json::json!(["ghost@example.org"]),
		"{refusal}"
	);
	assert_eq!(queued(dir.path()), 0, "nothing queued");
}

#[tokio::test]
async fn a_bidirectional_character_is_escaped_in_the_text_and_kept_in_the_property() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = draft(dir.path());
	let app = router(state_with(
		dir.path(),
		&["example.org"],
		vec![account("alice", "example.org", None)],
	));
	let address = "ghost\u{202e}@example.org";

	let (_, refusal) = submit(&app, &id, &[address]).await;

	assert_eq!(refusal["type"], "invalidRecipients", "{refusal}");
	assert_eq!(
		refusal["invalidRecipients"],
		serde_json::json!([address]),
		"{refusal}"
	);
	let description = refusal["description"].as_str().expect("description");
	assert!(
		description.contains("ghost\\u{202e}@example.org"),
		"{description}"
	);
	assert!(!description.contains('\u{202e}'), "{description}");
	assert_eq!(queued(dir.path()), 0, "nothing queued");
}

#[tokio::test]
async fn one_good_and_one_unknown_recipient_deliver_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = draft(dir.path());
	let app = router(state_with(
		dir.path(),
		&["example.org"],
		vec![account("alice", "example.org", None)],
	));
	let before = alice_messages(dir.path());

	let (_, refusal) = submit(&app, &id, &["alice@example.org", "ghost@example.org"]).await;

	assert_eq!(refusal["type"], "invalidRecipients", "{refusal}");
	assert_eq!(
		refusal["invalidRecipients"],
		serde_json::json!(["ghost@example.org"]),
		"{refusal}"
	);
	assert_eq!(queued(dir.path()), 0, "nothing queued");
	assert_eq!(
		alice_messages(dir.path()),
		before,
		"no copy delivered to alice"
	);
}

#[tokio::test]
async fn an_account_that_does_not_receive_answers_as_an_unknown_one() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = draft(dir.path());
	let app = router(state_with(
		dir.path(),
		&["example.org"],
		vec![
			account("alice", "example.org", None),
			account("bob", "example.org", Some(false)),
		],
	));

	let (_, refusal) = submit(&app, &id, &["bob@example.org"]).await;

	assert_eq!(
		refusal,
		serde_json::json!({
			"type": "invalidRecipients",
			"description": "bob@example.org does not exist on this server.",
			"invalidRecipients": ["bob@example.org"],
		}),
		"same answer as an unknown address"
	);
	assert_eq!(queued(dir.path()), 0, "nothing queued");
}

#[tokio::test]
async fn a_malformed_recipient_is_refused_with_a_good_one_before_anything_is_stored() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = draft(dir.path());
	let app = router(state_with(
		dir.path(),
		&["example.org"],
		vec![account("alice", "example.org", None)],
	));
	let before = alice_messages(dir.path());

	let (_, refusal) = submit(&app, &id, &["alice@example.org", "not-an-address"]).await;

	assert_eq!(
		refusal,
		serde_json::json!({
			"type": "invalidRecipients",
			"description": "not a valid address: not-an-address: not-an-address has no @.",
			"invalidRecipients": ["not-an-address"],
		}),
	);
	assert_eq!(queued(dir.path()), 0, "nothing queued");
	assert_eq!(alice_messages(dir.path()), before, "nothing stored");
}
