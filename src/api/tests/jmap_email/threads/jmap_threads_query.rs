//! `collapseThreads` in `Email/query` and `Email/queryChanges` (RFC 8621
//! section 4.4.3): the kept email of a thread is the first of it in the
//! requested order, and paging, totals and filters count the collapsed list.

use super::super::jmap_email_create::app;
use super::jmap_threads::{call, respond, store};
use serde_json::json;

fn by_received(ascending: bool) -> serde_json::Value {
	json!([{"property": "receivedAt", "isAscending": ascending}])
}

#[tokio::test]
async fn a_collapsed_query_keeps_the_first_of_each_thread_in_sort_order() {
	let (dir, app) = app();
	let first = store(dir.path(), "1", "Plan", "");
	let other = store(dir.path(), "2", "Invoice", "");
	let reply = store(dir.path(), "3", "Re: Plan", "<1@x>");

	let got = call(
		&app,
		"Email/query",
		json!({"collapseThreads": true, "sort": by_received(false)}),
	)
	.await;
	assert_eq!(got["ids"], json!([reply, other]), "newest first: {got}");
	let got = call(&app, "Email/query", json!({"collapseThreads": true})).await;
	assert_eq!(
		got["ids"],
		json!([reply, other]),
		"no sort is newest first: {got}"
	);
	let got = call(
		&app,
		"Email/query",
		json!({"collapseThreads": true, "sort": by_received(true)}),
	)
	.await;
	assert_eq!(got["ids"], json!([first, other]), "oldest first: {got}");
}

#[tokio::test]
async fn a_collapsed_query_pages_over_the_collapsed_list() {
	let (dir, app) = app();
	let first = store(dir.path(), "1", "Plan", "");
	let other = store(dir.path(), "2", "Invoice", "");
	store(dir.path(), "3", "Re: Plan", "<1@x>");

	let got = call(
		&app,
		"Email/query",
		json!({"collapseThreads": true, "sort": by_received(true),
			"calculateTotal": true, "limit": 1}),
	)
	.await;
	assert_eq!(got["ids"], json!([first]), "{got}");
	assert_eq!(got["total"], 2, "the total counts threads: {got}");
	let got = call(
		&app,
		"Email/query",
		json!({"collapseThreads": true, "sort": by_received(true),
			"calculateTotal": true, "limit": 1, "position": 1}),
	)
	.await;
	assert_eq!(got["ids"], json!([other]), "{got}");
	assert_eq!(got["total"], 2, "{got}");
}

#[tokio::test]
async fn a_collapsed_query_keeps_a_thread_by_its_first_matching_email() {
	let (dir, app) = app();
	store(dir.path(), "1", "Plan", "");
	let reply = store(dir.path(), "2", "Re: Plan", "<1@x>");

	let got = call(
		&app,
		"Email/query",
		json!({"collapseThreads": true, "filter": {"subject": "Re: Plan"},
			"calculateTotal": true}),
	)
	.await;
	assert_eq!(got["ids"], json!([reply]), "{got}");
	assert_eq!(got["total"], 1, "{got}");
}

#[tokio::test]
async fn a_collapsed_query_cannot_be_replayed_from_the_journal() {
	let (dir, app) = app();
	store(dir.path(), "1", "Plan", "");
	store(dir.path(), "2", "Re: Plan", "<1@x>");
	let query = call(&app, "Email/query", json!({})).await;
	let since = query["queryState"].clone();

	let got = respond(
		&app,
		"Email/queryChanges",
		json!({"sinceQueryState": since.clone(), "collapseThreads": true}),
	)
	.await;
	assert_eq!(
		got,
		json!(["error", {"type": "cannotCalculateChanges"}, "c1"])
	);
	// The same state replays when the list is not collapsed.
	let got = respond(
		&app,
		"Email/queryChanges",
		json!({"sinceQueryState": since}),
	)
	.await;
	assert_eq!(got[0], "Email/queryChanges", "{got}");
}
