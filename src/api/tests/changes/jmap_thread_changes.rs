//! `Thread/changes` (RFC 8621 section 3.2): a thread changes as its emails
//! arrive and leave, and pages by threads under `maxChanges`.

use super::super::jmap_email::jmap_email_create::app;
use super::super::jmap_email::threads::jmap_threads::{
	call, hold_lock, remove, respond, state, store,
};
use crate::imap::mailbox;
use serde_json::json;

#[tokio::test]
async fn a_removed_email_without_a_saved_thread_cannot_be_named() {
	let (dir, app) = app();
	store(dir.path(), "1", "Plan", "");
	let since = state(&app).await;
	let holder = hold_lock(dir.path());
	let lone = store(dir.path(), "2", "Invoice", "");
	drop(holder);
	remove(dir.path(), &lone);

	let got = respond(&app, "Thread/changes", json!({"sinceState": since})).await;
	assert_eq!(
		got,
		json!(["error", {"type": "cannotCalculateChanges"}, "c1"]),
		"{got}"
	);
}

#[tokio::test]
async fn a_live_email_without_a_saved_thread_is_created_once_its_thread_is_saved() {
	let (dir, app) = app();
	store(dir.path(), "1", "Plan", "");
	let since = state(&app).await;
	let holder = hold_lock(dir.path());
	let lone = store(dir.path(), "2", "Invoice", "");
	drop(holder);

	let got = call(&app, "Thread/changes", json!({"sinceState": since})).await;
	assert_eq!(got["created"], json!([lone]), "{got}");
	let got = call(&app, "Thread/get", json!({"ids": [lone]})).await;
	assert_eq!(
		got["list"],
		json!([{"id": lone, "emailIds": [lone]}]),
		"{got}"
	);
}

#[tokio::test]
async fn moving_the_only_email_of_a_thread_updates_that_thread() {
	let (dir, app) = app();
	let first = store(dir.path(), "1", "Plan", "");
	let since = state(&app).await;
	mailbox::create(dir.path(), "alice", "Kept").expect("create");
	let moved = call(
		&app,
		"Email/set",
		json!({"update": {first.clone(): {"mailboxIds": {"Kept": true}}}}),
	)
	.await;
	assert!(moved["updated"].is_object(), "{moved}");

	let got = call(&app, "Thread/changes", json!({"sinceState": since})).await;
	assert_eq!(got["updated"], json!([first]), "{got}");
	assert_eq!(got["created"], json!([]), "{got}");
	assert_eq!(got["destroyed"], json!([]), "{got}");
}

#[tokio::test]
async fn thread_changes_is_refused_when_the_thread_store_is_gone() {
	let (dir, app) = app();
	let first = store(dir.path(), "1", "Plan", "");
	let since = state(&app).await;
	remove(dir.path(), &first);
	for name in [".threads", ".thread_keys"] {
		std::fs::remove_file(dir.path().join("accounts/alice").join(name)).expect("remove");
	}
	crate::imap::threads::forget_cache();

	let got = respond(&app, "Thread/changes", json!({"sinceState": since})).await;
	assert_eq!(
		got,
		json!(["error", {"type": "cannotCalculateChanges"}, "c1"]),
		"{got}"
	);
}

#[tokio::test]
async fn thread_changes_pages_by_threads_with_max_changes() {
	let (dir, app) = app();
	// A state is only taken once the account has a thread.
	store(dir.path(), "0", "Zero", "");
	let since = state(&app).await;
	let first = store(dir.path(), "1", "Plan", "");
	let other = store(dir.path(), "2", "Invoice", "");

	let got = call(
		&app,
		"Thread/changes",
		json!({"sinceState": since, "maxChanges": 1}),
	)
	.await;
	assert_eq!(got["created"], json!([first]), "{got}");
	assert_eq!(got["hasMoreChanges"], true, "{got}");
	let next = got["newState"].clone();
	let got = call(
		&app,
		"Thread/changes",
		json!({"sinceState": next, "maxChanges": 1}),
	)
	.await;
	assert_eq!(got["created"], json!([other]), "{got}");
	assert_eq!(got["hasMoreChanges"], false, "{got}");
}
