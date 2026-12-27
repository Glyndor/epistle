//! `Thread/get`, `Thread/changes`, `collapseThreads`, the thread counts of a
//! mailbox (RFC 8621 sections 2, 3 and 4.4.3) and what a call answers when a
//! thread cannot be saved.

use super::super::base::{TOKEN, request_with_body};
use super::super::jmap_email_create::{app, create};
use crate::imap::mailbox::{self, Snapshot};
use crate::storage::MessageCrypto;
use axum::Router;
use base64::Engine as _;
use serde_json::{Value, json};
use std::path::Path;

pub(in super::super::super) fn store(
	dir: &Path,
	id: &str,
	subject: &str,
	references: &str,
) -> String {
	let raw = format!(
		"From: a@example.org\r\nSubject: {subject}\r\nMessage-ID: <{id}@x>\r\nReferences: {references}\r\n\r\nbody\r\n"
	);
	let crypto = MessageCrypto::disabled();
	mailbox::append(dir, "alice", "INBOX", &[], raw.as_bytes(), &crypto)
		.expect("append")
		.to_string()
}

pub(in super::super::super) fn remove(dir: &Path, id: &str) {
	let crypto = MessageCrypto::disabled();
	let inbox = Snapshot::open(dir, "alice", "INBOX", &crypto).expect("inbox");
	let held: Vec<_> = inbox
		.messages()
		.filter(|m| m.id().to_string() == id)
		.map(|m| m.id())
		.collect();
	mailbox::remove_appended(dir, "alice", "INBOX", &held, &crypto);
}

/// The whole method response: its name and its arguments.
pub(in super::super::super) async fn respond(app: &Router, method: &str, mut args: Value) -> Value {
	args["accountId"] = json!("alice");
	let req = json!({"using": [], "methodCalls": [[method, args, "c1"]]});
	let (_, body) =
		request_with_body(app, "POST", "/jmap/api", Some(TOKEN.as_str()), Some(req)).await;
	body["methodResponses"][0].clone()
}

pub(in super::super::super) async fn call(app: &Router, method: &str, args: Value) -> Value {
	respond(app, method, args).await[1].clone()
}

pub(in super::super::super) async fn state(app: &Router) -> String {
	let got = call(app, "Thread/get", json!({"ids": []})).await;
	got["state"].as_str().expect("state").to_string()
}

pub(in super::super::super) async fn thread_id(app: &Router, id: &str) -> Value {
	let got = call(app, "Email/get", json!({"ids": [id]})).await;
	got["list"][0]["threadId"].clone()
}

pub(in super::super::super) fn hold_lock(dir: &Path) -> std::fs::File {
	let holder = std::fs::File::options()
		.create(true)
		.truncate(false)
		.write(true)
		.open(dir.join("accounts/alice/.threads_lock"))
		.expect("lock file");
	holder.lock().expect("lock");
	holder
}

fn messages(dir: &Path) -> usize {
	std::fs::read_dir(dir.join("accounts/alice/new"))
		.expect("inbox")
		.filter(|entry| {
			let name = entry.as_ref().expect("entry").file_name();
			name.to_string_lossy().ends_with(".eml")
		})
		.count()
}

#[tokio::test]
async fn a_conversation_is_one_thread_everywhere() {
	let (dir, app) = app();
	let first = store(dir.path(), "1", "Plan", "");
	let other = store(dir.path(), "2", "Invoice", "");
	let reply = store(dir.path(), "3", "Re: Plan", "<1@x>");

	let got = call(&app, "Thread/get", json!({"ids": [first, reply]})).await;
	assert_eq!(
		got["list"],
		json!([{"id": first, "emailIds": [first, reply]}]),
		"{got}"
	);
	assert_eq!(got["notFound"], json!([reply]), "not a thread id: {got}");
	assert_eq!(thread_id(&app, &reply).await, json!(first));

	let sort = json!([{"property": "receivedAt", "isAscending": true}]);
	let got = call(
		&app,
		"Email/query",
		json!({"collapseThreads": true, "sort": sort, "calculateTotal": true}),
	)
	.await;
	assert_eq!(got["ids"], json!([first, other]), "{got}");
	assert_eq!(got["total"], 2, "{got}");
	assert_eq!(got["canCalculateChanges"], false, "{got}");
	let got = call(&app, "Email/query", json!({"collapseThreads": false})).await;
	assert_eq!(got["ids"].as_array().expect("ids").len(), 3, "{got}");

	let got = call(&app, "Mailbox/get", json!({"ids": ["INBOX"]})).await;
	let inbox = &got["list"][0];
	assert_eq!(inbox["totalEmails"], 3, "{got}");
	assert_eq!(inbox["totalThreads"], 2, "{got}");
	assert_eq!(inbox["unreadThreads"], 2, "{got}");
}

#[tokio::test]
async fn thread_changes_name_threads_not_emails() {
	let (dir, app) = app();
	let first = store(dir.path(), "1", "Plan", "");
	let since = state(&app).await;
	let reply = store(dir.path(), "3", "Re: Plan", "<1@x>");
	let other = store(dir.path(), "2", "Invoice", "");
	let got = call(&app, "Thread/changes", json!({"sinceState": since})).await;
	assert_eq!(got["updated"], json!([first]), "{got}");
	assert_eq!(got["created"], json!([other]), "{got}");
	assert_eq!(got["destroyed"], json!([]), "{got}");

	let since = state(&app).await;
	remove(dir.path(), &first);
	let got = call(&app, "Thread/changes", json!({"sinceState": since})).await;
	assert_eq!(got["updated"], json!([first]), "one email left: {got}");
	assert_eq!(got["destroyed"], json!([]), "{got}");
	remove(dir.path(), &reply);
	let got = call(&app, "Thread/changes", json!({"sinceState": since})).await;
	assert_eq!(got["destroyed"], json!([first]), "{got}");
}

#[tokio::test]
async fn thread_changes_refuses_the_state_kind_of_the_retired_threads() {
	let (_dir, app) = app();
	let mut payload = vec![3u8];
	payload.extend_from_slice(uuid::Uuid::now_v7().as_bytes());
	payload.extend_from_slice(&0u64.to_be_bytes());
	let since = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload);
	let got = respond(&app, "Thread/changes", json!({"sinceState": since})).await;
	assert_eq!(
		got,
		json!(["error", {"type": "cannotCalculateChanges"}, "c1"])
	);
}

#[tokio::test]
async fn an_email_filed_in_two_mailboxes_is_listed_once_in_its_thread() {
	let (dir, app) = app();
	let first = store(dir.path(), "1", "Plan", "");
	let reply = store(dir.path(), "2", "Re: Plan", "<1@x>");
	// The first email is filed again in another mailbox, and that copy arrives
	// after the reply, so the two entries of it are not next to each other.
	let archive = dir.path().join("accounts/alice/folders/Archive/new");
	std::fs::create_dir_all(&archive).expect("mailbox");
	let copy = archive.join(format!("{first}.eml"));
	std::fs::copy(
		dir.path()
			.join("accounts/alice/new")
			.join(format!("{first}.eml")),
		&copy,
	)
	.expect("copy");
	let later = std::time::SystemTime::now() + std::time::Duration::from_secs(3600);
	std::fs::File::options()
		.write(true)
		.open(&copy)
		.expect("open")
		.set_modified(later)
		.expect("date");

	let got = call(&app, "Thread/get", json!({"ids": null})).await;
	assert_eq!(
		got["list"],
		json!([{"id": first, "emailIds": [first, reply]}]),
		"{got}"
	);
}

#[tokio::test]
async fn no_answer_carries_a_thread_that_is_not_saved() {
	let (dir, app) = app();
	let first = store(dir.path(), "1", "Plan", "");
	let holder = hold_lock(dir.path());
	// Delivered without a thread, as the lock is busy.
	let reply = store(dir.path(), "2", "Re: Plan", "<1@x>");
	let unavailable = json!(["error", {"type": "serverUnavailable"}, "c1"]);
	let busy = [
		("Email/get", json!({"ids": [reply]})),
		("Thread/get", json!({"ids": [first]})),
		("Mailbox/get", json!({})),
		("Email/query", json!({"collapseThreads": true})),
	];
	for (method, args) in busy {
		assert_eq!(respond(&app, method, args).await, unavailable, "{method}");
	}
	drop(holder);
	assert_eq!(thread_id(&app, &reply).await, json!(first));
}

#[tokio::test]
async fn a_file_that_cannot_be_written_fails_the_call() {
	let (dir, app) = app();
	std::fs::create_dir(dir.path().join("accounts/alice/.threads")).expect("in the way");
	let id = store(dir.path(), "1", "Plan", "");
	let got = respond(&app, "Email/get", json!({"ids": [id]})).await;
	assert_eq!(got[1]["type"], "serverUnavailable", "{got}");
}

#[tokio::test]
async fn a_create_or_copy_that_cannot_save_its_thread_leaves_nothing() {
	let (dir, app) = app();
	let source = store(dir.path(), "1", "Plan", "");
	let holder = hold_lock(dir.path());
	let started = std::time::Instant::now();
	let got = call(
		&app,
		"Email/set",
		json!({"create": {
			"a": {"mailboxIds": {"INBOX": true}, "subject": "One"},
			"b": {"mailboxIds": {"INBOX": true}, "subject": "Two"},
		}}),
	)
	.await;
	// Two creations, one wait for the lock.
	assert!(started.elapsed() < std::time::Duration::from_millis(2900));
	for cid in ["a", "b"] {
		assert_eq!(got["notCreated"][cid]["type"], "serverUnavailable", "{got}");
	}
	let got = call(
		&app,
		"Email/copy",
		json!({"fromAccountId": "alice",
			"create": {"c": {"id": source, "mailboxIds": {"INBOX": true}}}}),
	)
	.await;
	assert_eq!(got["notCreated"]["c"]["type"], "serverUnavailable", "{got}");
	assert_eq!(messages(dir.path()), 1, "nothing was left behind");
	drop(holder);
	let got = create(&app, json!({})).await;
	let id = got["created"]["e"]["id"].as_str().expect("id");
	assert_eq!(thread_id(&app, id).await, got["created"]["e"]["threadId"]);
}

#[tokio::test]
async fn a_compaction_that_fails_does_not_change_the_answer() {
	let (dir, app) = app();
	crate::imap::threads::compact_often();
	// A link to itself cannot be listed, whoever asks.
	std::os::unix::fs::symlink("folders", dir.path().join("accounts/alice/folders")).expect("link");
	for n in 0..12 {
		let got = create(&app, json!({"subject": format!("Number {n}")})).await;
		let id = got["created"]["e"]["id"]
			.as_str()
			.unwrap_or_else(|| panic!("created: {got}"));
		assert_eq!(thread_id(&app, id).await, got["created"]["e"]["threadId"]);
	}
}

#[tokio::test]
async fn an_email_state_from_before_threads_is_refused() {
	let (dir, app) = app();
	store(dir.path(), "1", "Plan", "");
	let got = call(&app, "Email/get", json!({"ids": []})).await;
	let current = got["state"].as_str().expect("state");
	let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
	let mut payload = engine.decode(current).expect("base64");
	payload[0] = 1;
	let old = engine.encode(payload);
	let refused = json!(["error", {"type": "cannotCalculateChanges"}, "c1"]);
	let got = respond(&app, "Email/changes", json!({"sinceState": old})).await;
	assert_eq!(got, refused);
	let got = respond(&app, "Email/queryChanges", json!({"sinceQueryState": old})).await;
	assert_eq!(got, refused);
	let second = store(dir.path(), "2", "Invoice", "");
	let got = call(&app, "Email/changes", json!({"sinceState": current})).await;
	assert_eq!(got["created"], json!([second]), "{got}");
}

#[tokio::test]
async fn a_damaged_message_fails_no_answer() {
	let (dir, app) = app();
	let first = store(dir.path(), "1", "Plan", "");
	let damaged = store(dir.path(), "2", "Re: Plan", "<1@x>");
	let third = store(dir.path(), "3", "Re: Plan", "<1@x>");
	// As stored before threads were saved.
	for name in [".threads", ".thread_keys"] {
		std::fs::remove_file(dir.path().join("accounts/alice").join(name)).expect("remove");
	}
	let sealed = MessageCrypto::for_test(&[7; 32])
		.encode(b"x")
		.expect("seal");
	std::fs::write(
		dir.path().join(format!("accounts/alice/new/{damaged}.eml")),
		sealed,
	)
	.expect("damage");
	crate::imap::threads::forget_cache();

	let ids = json!({"ids": [first, damaged, third]});
	let got = call(&app, "Email/get", ids.clone()).await;
	let list = &got["list"];
	// The damaged one as before threads: no header, its own id as thread.
	assert_eq!(list[1]["id"], json!(damaged), "{got}");
	assert_eq!(list[1]["threadId"], json!(damaged), "{got}");
	for property in ["subject", "from", "to", "messageId", "references"] {
		assert_eq!(list[1][property], Value::Null, "{property}: {got}");
	}
	assert_eq!(list[1]["mailboxIds"], json!({"INBOX": true}), "{got}");
	assert_eq!(list[0]["subject"], "Plan", "{got}");
	assert_eq!(list[0]["threadId"], json!(first), "{got}");
	assert_eq!(list[2]["subject"], "Re: Plan", "{got}");
	assert_eq!(list[2]["threadId"], json!(first), "{got}");
	assert_eq!(call(&app, "Email/get", ids.clone()).await, got, "twice");

	let sort = json!([{"property": "receivedAt", "isAscending": true}]);
	let query = call(
		&app,
		"Email/query",
		json!({"collapseThreads": true, "sort": sort}),
	)
	.await;
	assert_eq!(query["ids"], json!([first, damaged]), "{query}");
	let threads = call(&app, "Thread/get", json!({"ids": [first, damaged]})).await;
	assert_eq!(
		threads["list"],
		json!([
			{"id": first, "emailIds": [first, third]},
			{"id": damaged, "emailIds": [damaged]},
		]),
		"{threads}"
	);
	let inbox = call(&app, "Mailbox/get", json!({"ids": ["INBOX"]})).await;
	assert_eq!(inbox["list"][0]["totalThreads"], 2, "{inbox}");

	crate::imap::threads::forget_cache();
	assert_eq!(call(&app, "Email/get", ids).await, got, "after a restart");
}
