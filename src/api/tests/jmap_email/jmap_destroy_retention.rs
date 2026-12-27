//! JMAP `Email/set` removes a message the way IMAP does: a destroy archives it
//! under retention, and a move to another mailbox leaves no archived copy.

use super::base::{TOKEN, request_with_body, test_state};
use super::router;
use axum::http::StatusCode;
use serde_json::{Map, json};

/// A message in `alice`'s INBOX, written the way delivery writes it.
fn inbox_message(dir: &std::path::Path) -> uuid::Uuid {
	let inbox = dir.join("accounts").join("alice").join("new");
	std::fs::create_dir_all(&inbox).expect("mkdir");
	let id = uuid::Uuid::now_v7();
	std::fs::write(
		inbox.join(format!("{id}.eml")),
		b"Subject: x\r\n\r\nbody\r\n",
	)
	.expect("write");
	id
}

#[tokio::test]
async fn destroy_archives_the_message_under_retention() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = inbox_message(dir.path());
	let app = router(test_state(dir.path(), 0).with_deleted_retention_days(30));
	let req = json!({"methodCalls": [["Email/set",
		{"accountId": "alice", "destroy": [id.to_string()]}, "d1"]]});
	let (status, body) =
		request_with_body(&app, "POST", "/jmap/api", Some(TOKEN.as_str()), Some(req)).await;
	assert_eq!(status, StatusCode::OK);
	assert_eq!(
		body["methodResponses"][0][1]["destroyed"][0],
		id.to_string(),
		"{body}"
	);
	let account = dir.path().join("accounts").join("alice");
	assert!(!account.join("new").join(format!("{id}.eml")).exists());
	assert!(
		account.join(".archive").join(format!("{id}.eml")).exists(),
		"a JMAP destroy is archived under retention",
	);
}

#[tokio::test]
async fn destroy_without_retention_deletes_the_message_at_once() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = inbox_message(dir.path());
	let app = router(test_state(dir.path(), 0));
	let req = json!({"methodCalls": [["Email/set",
		{"accountId": "alice", "destroy": [id.to_string()]}, "d1"]]});
	let (status, _) =
		request_with_body(&app, "POST", "/jmap/api", Some(TOKEN.as_str()), Some(req)).await;
	assert_eq!(status, StatusCode::OK);
	let account = dir.path().join("accounts").join("alice");
	assert!(!account.join("new").join(format!("{id}.eml")).exists());
	assert!(
		!account.join(".archive").exists(),
		"retention 0 must not start archiving on its own",
	);
}

#[tokio::test]
async fn a_move_to_another_mailbox_leaves_no_archived_copy_under_retention() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = inbox_message(dir.path());
	let app = router(test_state(dir.path(), 0).with_deleted_retention_days(30));
	let req = json!({"methodCalls": [["Mailbox/set",
		{"accountId": "alice", "create": {"c": {"name": "Work"}}}, "m1"]]});
	request_with_body(&app, "POST", "/jmap/api", Some(TOKEN.as_str()), Some(req)).await;

	let mut update = Map::new();
	update.insert(id.to_string(), json!({"mailboxIds": {"Work": true}}));
	let req = json!({"methodCalls": [["Email/set",
		{"accountId": "alice", "update": update}, "u1"]]});
	let (status, body) =
		request_with_body(&app, "POST", "/jmap/api", Some(TOKEN.as_str()), Some(req)).await;
	assert_eq!(status, StatusCode::OK);
	assert!(
		body["methodResponses"][0][1]["updated"]
			.get(id.to_string().as_str())
			.is_some(),
		"{body}"
	);

	let account = dir.path().join("accounts").join("alice");
	assert!(!account.join("new").join(format!("{id}.eml")).exists());
	assert!(
		!account.join(".archive").exists(),
		"a move archives nothing: the mail is in its new mailbox",
	);
	let moved: Vec<String> = std::fs::read_dir(account.join("folders").join("Work").join("new"))
		.expect("read")
		.flatten()
		.map(|entry| entry.file_name().to_string_lossy().into_owned())
		.collect();
	let copies: Vec<&String> = moved.iter().filter(|name| name.ends_with(".eml")).collect();
	assert_eq!(copies.len(), 1, "the message is in Work: {moved:?}");
	let stored = std::fs::read(
		account
			.join("folders")
			.join("Work")
			.join("new")
			.join(copies[0]),
	)
	.expect("the moved message");
	assert_eq!(stored, b"Subject: x\r\n\r\nbody\r\n");
}

#[tokio::test]
async fn a_destroy_under_retention_archives_the_message_encrypted() {
	let dir = tempfile::tempdir().expect("tempdir");
	let raw = b"From: a@example.org\r\nSubject: sealed\r\n\r\nsecret body\r\n";
	let key = b"0123456789abcdef0123456789abcdef";
	let id = crate::imap::mailbox::append(
		dir.path(),
		"alice",
		"INBOX",
		&[],
		raw,
		&crate::storage::MessageCrypto::for_test(key),
	)
	.expect("append");
	let app = router(
		test_state(dir.path(), 0)
			.with_crypto(crate::storage::MessageCrypto::for_test(key))
			.with_deleted_retention_days(30),
	);
	let req = json!({"methodCalls": [["Email/set",
		{"accountId": "alice", "destroy": [id.to_string()]}, "d1"]]});
	let (status, body) =
		request_with_body(&app, "POST", "/jmap/api", Some(TOKEN.as_str()), Some(req)).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(
		body["methodResponses"][0][1]["destroyed"][0],
		id.to_string(),
		"{body}"
	);

	let archived = std::fs::read(
		dir.path()
			.join("accounts")
			.join("alice")
			.join(".archive")
			.join(format!("{id}.eml")),
	)
	.expect("archive copy");
	assert!(
		archived.starts_with(b"EPENC1\0"),
		"the archive copy is encrypted"
	);
	assert!(
		!archived
			.windows(b"secret body".len())
			.any(|w| w == b"secret body"),
		"no plaintext copy is written"
	);
}
