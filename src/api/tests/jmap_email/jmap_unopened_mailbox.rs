//! A message of a mailbox that cannot be opened is there: no method tells the
//! client that it, or its thread, does not exist.

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use axum::http::StatusCode;
use serde_json::{Value, json};

use super::base::{TOKEN, request, request_with_body, test_state};
use super::router;
use crate::storage::MessageCrypto;

fn append(dir: &Path, mailbox: &str, raw: &[u8]) -> String {
	crate::imap::mailbox::append(dir, "alice", mailbox, &[], raw, &MessageCrypto::disabled())
		.expect("append")
		.to_string()
}

const FIRST: &[u8] =
	b"From: alice@example.org\r\nTo: bob@example.org\r\nSubject: kept\r\nMessage-ID: <1@x>\r\n\r\nbody\r\n";

/// A store with one message in the inbox of alice.
fn store() -> (tempfile::TempDir, String) {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = append(dir.path(), "INBOX", FIRST);
	(dir, id)
}

/// The inbox, read-only until dropped: it cannot be opened.
struct Unopened(PathBuf);

impl Unopened {
	fn inbox(dir: &Path) -> Self {
		let inbox = dir.join("accounts/alice/new");
		std::fs::set_permissions(&inbox, std::fs::Permissions::from_mode(0o500))
			.expect("read only");
		assert!(
			std::fs::File::create(inbox.join("probe")).is_err(),
			"this test needs a folder that cannot be changed, so it must not run as root"
		);
		Unopened(inbox)
	}
}

impl Drop for Unopened {
	fn drop(&mut self) {
		let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
	}
}

/// One method call; its response, name and arguments.
async fn call(app: &axum::Router, method: &str, args: Value) -> Value {
	let req = json!({ "methodCalls": [[method, args, "c"]] });
	let (status, body) =
		request_with_body(app, "POST", "/jmap/api", Some(TOKEN.as_str()), Some(req)).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	body["methodResponses"][0].clone()
}

#[tokio::test]
async fn a_destroy_is_a_server_failure_and_an_unknown_id_stays_not_found() {
	let (dir, id) = store();
	let app = router(test_state(dir.path(), 0));
	let _unopened = Unopened::inbox(dir.path());
	let unknown = uuid::Uuid::now_v7().to_string();

	let answer = call(
		&app,
		"Email/set",
		json!({ "accountId": "alice", "destroy": [id, unknown] }),
	)
	.await;

	assert_eq!(
		answer[1]["notDestroyed"][&id]["type"], "serverFail",
		"{answer}"
	);
	assert_eq!(
		answer[1]["notDestroyed"][&unknown]["type"], "notFound",
		"{answer}"
	);
}

#[tokio::test]
async fn email_get_is_a_server_failure() {
	let (dir, id) = store();
	let app = router(test_state(dir.path(), 0));
	let _unopened = Unopened::inbox(dir.path());

	let answer = call(
		&app,
		"Email/get",
		json!({ "accountId": "alice", "ids": [id] }),
	)
	.await;

	assert_eq!(answer[0], "error", "{answer}");
	assert_eq!(answer[1]["type"], "serverFail", "{answer}");
}

#[tokio::test]
async fn a_copy_a_submission_and_an_attachment_are_server_failures() {
	let (dir, id) = store();
	let app = router(test_state(dir.path(), 0));
	let _unopened = Unopened::inbox(dir.path());

	let copied = call(
		&app,
		"Email/copy",
		json!({ "fromAccountId": "alice", "accountId": "alice",
			"create": { "c": { "id": id, "mailboxIds": { "Work": true } } } }),
	)
	.await;
	let submitted = call(
		&app,
		"EmailSubmission/set",
		json!({ "accountId": "alice", "create": { "s": { "emailId": id } } }),
	)
	.await;
	let attached = call(
		&app,
		"Email/set",
		json!({ "accountId": "alice",
			"create": { "e": { "mailboxIds": { "Work": true }, "attachments": [{ "blobId": id }] } } }),
	)
	.await;

	assert_eq!(
		copied[1]["notCreated"]["c"]["type"], "serverFail",
		"{copied}"
	);
	assert_eq!(
		submitted[1]["notCreated"]["s"]["type"], "serverFail",
		"{submitted}"
	);
	assert_eq!(
		attached[1]["notCreated"]["e"]["type"], "serverFail",
		"{attached}"
	);
}

#[tokio::test]
async fn a_download_is_a_server_failure() {
	let (dir, id) = store();
	let app = router(test_state(dir.path(), 0));
	let _unopened = Unopened::inbox(dir.path());

	let (status, body) = request(
		&app,
		"GET",
		&format!("/jmap/download/alice/{id}/x"),
		Some(TOKEN.as_str()),
	)
	.await;

	assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
}

#[tokio::test]
async fn thread_get_is_a_server_failure() {
	let (dir, id) = store();
	let app = router(test_state(dir.path(), 0));
	let _unopened = Unopened::inbox(dir.path());

	// A message that no other mailbox holds is alone in its own thread.
	let answer = call(
		&app,
		"Thread/get",
		json!({ "accountId": "alice", "ids": [id] }),
	)
	.await;

	assert_eq!(answer[0], "error", "{answer}");
	assert_eq!(answer[1]["type"], "serverFail", "{answer}");
}

#[tokio::test]
async fn thread_changes_do_not_report_the_thread_destroyed() {
	let (dir, id) = store();
	let reply = append(
		dir.path(),
		"Work",
		b"From: bob@example.org\r\nSubject: Re: kept\r\nReferences: <1@x>\r\n\r\nbody\r\n",
	);
	let app = router(test_state(dir.path(), 0));
	let before = call(
		&app,
		"Thread/get",
		json!({ "accountId": "alice", "ids": [id] }),
	)
	.await;
	let since = before[1]["state"].as_str().expect("state").to_string();
	let gone = call(
		&app,
		"Email/set",
		json!({ "accountId": "alice", "destroy": [reply] }),
	)
	.await;
	assert_eq!(gone[1]["destroyed"], json!([reply]), "{gone}");
	// Already indexed, a read-only folder still opens: this one cannot be listed.
	let _unopened = Unopened::inbox(dir.path());
	std::fs::set_permissions(
		dir.path().join("accounts/alice/new"),
		std::fs::Permissions::from_mode(0o000),
	)
	.expect("unreadable");

	let answer = call(
		&app,
		"Thread/changes",
		json!({ "accountId": "alice", "sinceState": since }),
	)
	.await;

	assert_eq!(answer[0], "error", "{answer}");
	assert_eq!(answer[1]["type"], "serverFail", "{answer}");
}

/// The folders of the account, unlistable: the mailboxes in them are unknown.
struct UnlistableFolders(PathBuf);

impl UnlistableFolders {
	fn of(dir: &Path) -> Self {
		let folders = dir.join("accounts/alice/folders");
		std::fs::set_permissions(&folders, std::fs::Permissions::from_mode(0o300))
			.expect("unlistable");
		assert!(
			std::fs::read_dir(&folders).is_err(),
			"this test needs a directory that cannot be listed, so it must not run as root"
		);
		UnlistableFolders(folders)
	}
}

impl Drop for UnlistableFolders {
	fn drop(&mut self) {
		let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
	}
}

#[tokio::test]
async fn a_message_of_a_folder_that_cannot_be_listed_is_a_server_failure() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = append(dir.path(), "Work", FIRST);
	let app = router(test_state(dir.path(), 0));
	let _folders = UnlistableFolders::of(dir.path());

	let destroyed = call(
		&app,
		"Email/set",
		json!({ "accountId": "alice", "destroy": [id] }),
	)
	.await;
	let updated = call(
		&app,
		"Email/set",
		json!({ "accountId": "alice", "update": { (&id): { "keywords/$seen": true } } }),
	)
	.await;
	let got = call(
		&app,
		"Email/get",
		json!({ "accountId": "alice", "ids": [id] }),
	)
	.await;
	let copied = call(
		&app,
		"Email/copy",
		json!({ "fromAccountId": "alice", "accountId": "alice",
			"create": { "c": { "id": id, "mailboxIds": { "INBOX": true } } } }),
	)
	.await;
	let threads = call(
		&app,
		"Thread/get",
		json!({ "accountId": "alice", "ids": [id] }),
	)
	.await;

	assert_eq!(
		destroyed[1]["notDestroyed"][&id]["type"], "serverFail",
		"{destroyed}"
	);
	assert_eq!(
		updated[1]["notUpdated"][&id]["type"], "serverFail",
		"{updated}"
	);
	assert_eq!(got[1]["type"], "serverFail", "{got}");
	assert_eq!(
		copied[1]["notCreated"]["c"]["type"], "serverFail",
		"{copied}"
	);
	assert_eq!(threads[1]["type"], "serverFail", "{threads}");
}
