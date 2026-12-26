//! A copy and a change of mailbox keep the thread.

use super::super::jmap_email_create::{app, create};
use super::super::router;
use super::jmap_threads::{call, hold_lock, respond, store, thread_id};
use crate::directory_store::DynamicAccount;
use crate::imap::mailbox;
use serde_json::json;

#[tokio::test]
async fn a_copy_of_a_reply_in_the_same_account_joins_the_thread_of_the_root() {
	let (dir, app) = app();
	let first = store(dir.path(), "1", "Plan", "");
	let reply = store(dir.path(), "2", "Re: Plan", "<1@x>");
	mailbox::create(dir.path(), "alice", "Kept").expect("create");
	let copied = call(
		&app,
		"Email/copy",
		json!({"fromAccountId": "alice",
			"create": {"c": {"id": reply, "mailboxIds": {"Kept": true}}}}),
	)
	.await;
	assert_eq!(copied["created"]["c"]["threadId"], json!(first), "{copied}");
	let threads = call(&app, "Thread/get", json!({"ids": [first]})).await;
	let emails = threads["list"][0]["emailIds"].as_array().expect("emails");
	assert_eq!(emails.len(), 3, "{threads}");
}

#[tokio::test]
async fn a_copy_of_a_message_without_a_saved_thread_gets_a_thread() {
	let (dir, app) = app();
	let holder = hold_lock(dir.path());
	let lone = store(dir.path(), "1", "Invoice", "");
	drop(holder);
	let copied = call(
		&app,
		"Email/copy",
		json!({"fromAccountId": "alice",
			"create": {"c": {"id": lone, "mailboxIds": {"INBOX": true}}}}),
	)
	.await;
	assert_eq!(copied["created"]["c"]["threadId"], json!(lone), "{copied}");
}

#[tokio::test]
async fn a_move_made_while_the_thread_lock_is_busy_keeps_the_thread() {
	let (dir, app) = app();
	let first = store(dir.path(), "1", "Plan", "");
	let reply = store(dir.path(), "2", "Re: Plan", "<1@x>");
	mailbox::create(dir.path(), "alice", "Kept").expect("create");
	let holder = hold_lock(dir.path());
	let moved = call(
		&app,
		"Email/set",
		json!({"update": {reply.clone(): {"mailboxIds": {"Kept": true}}}}),
	)
	.await;
	assert!(moved["updated"].is_object(), "{moved}");
	// The thread of the moved email is saved by the next reader, which waits.
	let got = respond(&app, "Thread/get", json!({"ids": [first]})).await;
	assert_eq!(
		got,
		json!(["error", {"type": "serverUnavailable"}, "c1"]),
		"{got}"
	);
	drop(holder);
	let got = call(&app, "Thread/get", json!({"ids": [first]})).await;
	let emails = got["list"][0]["emailIds"].as_array().expect("emails");
	assert_eq!(emails.len(), 2, "{got}");
	assert!(!emails.contains(&json!(reply)), "the moved message: {got}");
}

#[tokio::test]
async fn a_copy_in_the_same_account_stays_in_the_thread() {
	let (dir, app) = app();
	let created = create(&app, json!({})).await;
	let source = created["created"]["e"]["id"].as_str().expect("source id");
	let thread = thread_id(&app, source).await;
	mailbox::create(dir.path(), "alice", "Kept").expect("create");
	let copied = call(
		&app,
		"Email/copy",
		json!({"fromAccountId": "alice",
			"create": {"c": {"id": source, "mailboxIds": {"Kept": true}}}}),
	)
	.await;
	let copy = &copied["created"]["c"];
	assert_eq!(copy["threadId"], thread, "{copied}");
	assert_ne!(copy["id"], source, "{copied}");
	let threads = call(&app, "Thread/get", json!({"ids": [thread]})).await;
	let emails = threads["list"][0]["emailIds"].as_array().expect("emails");
	assert_eq!(emails.len(), 2, "{threads}");
}

#[tokio::test]
async fn a_change_of_mailbox_keeps_the_thread() {
	let (dir, app) = app();
	let first = store(dir.path(), "1", "Plan", "");
	let reply = store(dir.path(), "2", "Re: Plan", "<1@x>");
	assert_eq!(thread_id(&app, &reply).await, json!(first));
	mailbox::create(dir.path(), "alice", "Kept").expect("create");
	let moved = call(
		&app,
		"Email/set",
		json!({"update": {reply.clone(): {"mailboxIds": {"Kept": true}}}}),
	)
	.await;
	assert!(moved["updated"].is_object(), "{moved}");
	let got = call(&app, "Thread/get", json!({"ids": [first]})).await;
	let emails = got["list"][0]["emailIds"].as_array().expect("emails");
	assert_eq!(emails.len(), 2, "{got}");
	assert!(!emails.contains(&json!(reply)), "the moved message: {got}");
}

#[tokio::test]
async fn a_copy_into_another_account_starts_from_its_own_header() {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::create_dir_all(dir.path().join("accounts").join("alice")).expect("mkdir");
	let state = super::super::base::test_state(dir.path(), 0);
	state
		.store()
		.add(DynamicAccount {
			name: "carol".to_string(),
			addresses: vec!["carol@example.org".to_string()],
			password_hash: "$argon2id$secret".to_string(),
			..DynamicAccount::default()
		})
		.expect("carol");
	let app = router(state);
	let first = store(dir.path(), "1", "Plan", "");
	let reply = store(dir.path(), "2", "Re: Plan", "<1@x>");
	assert_eq!(thread_id(&app, &reply).await, json!(first));
	let req = json!({"using": [], "methodCalls": [["Email/copy", {
		"accountId": "carol", "fromAccountId": "alice",
		"create": {"c": {"id": reply, "mailboxIds": {"INBOX": true}}}}, "c1"]]});
	let (_, body) = super::super::base::request_with_body(
		&app,
		"POST",
		"/jmap/api",
		Some(super::super::base::TOKEN.as_str()),
		Some(req),
	)
	.await;
	let got = &body["methodResponses"][0][1];
	assert!(got["created"]["c"]["id"].is_string(), "{got}");
	assert_eq!(
		got["created"]["c"]["threadId"], got["created"]["c"]["id"],
		"{got}"
	);
}
