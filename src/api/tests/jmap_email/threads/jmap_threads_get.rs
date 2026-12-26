//! `Thread/get` (RFC 8621 section 3.1): the ids it is given, the members of
//! each thread, and what it names when a root is removed or an id repeats.

use super::super::jmap_email_create::app;
use super::jmap_threads::{call, remove, respond, store};
use crate::api::jmap::MAX_OBJECTS_IN_GET;
use serde_json::json;

#[tokio::test]
async fn thread_get_names_a_string_that_is_no_id_as_not_found() {
	let (dir, app) = app();
	let first = store(dir.path(), "1", "Plan", "");
	let reply = store(dir.path(), "2", "Re: Plan", "<1@x>");

	let got = call(&app, "Thread/get", json!({"ids": ["not-a-uuid", first]})).await;
	assert_eq!(got["notFound"], json!(["not-a-uuid"]), "{got}");
	assert_eq!(
		got["list"],
		json!([{"id": first, "emailIds": [first, reply]}]),
		"{got}"
	);
}

#[tokio::test]
async fn a_repeated_id_is_answered_once_per_occurrence() {
	let (dir, app) = app();
	let first = store(dir.path(), "1", "Plan", "");
	let reply = store(dir.path(), "2", "Re: Plan", "<1@x>");
	let entry = json!({"id": first, "emailIds": [first, reply]});

	let got = call(&app, "Thread/get", json!({"ids": [first, first]})).await;
	assert_eq!(got["list"], json!([entry, entry]), "{got}");
	assert_eq!(got["notFound"], json!([]), "{got}");
}

#[tokio::test]
async fn thread_get_keeps_a_thread_whose_root_is_removed() {
	let (dir, app) = app();
	let first = store(dir.path(), "1", "Plan", "");
	let reply = store(dir.path(), "2", "Re: Plan", "<1@x>");
	remove(dir.path(), &first);

	let got = call(&app, "Thread/get", json!({"ids": [first]})).await;
	assert_eq!(
		got["list"],
		json!([{"id": first, "emailIds": [reply]}]),
		"{got}"
	);
	assert_eq!(got["notFound"], json!([]), "{got}");
}

#[tokio::test]
async fn thread_get_without_ids_answers_every_thread_up_to_the_limit() {
	let (dir, app) = app();
	let first = store(dir.path(), "1", "Plan", "");
	let other = store(dir.path(), "2", "Invoice", "");
	let reply = store(dir.path(), "3", "Re: Plan", "<1@x>");
	let all = json!([
		{"id": first, "emailIds": [first, reply]},
		{"id": other, "emailIds": [other]},
	]);
	for args in [json!({}), json!({"ids": null})] {
		let got = call(&app, "Thread/get", args).await;
		assert_eq!(got["list"], all, "{got}");
		assert_eq!(got["notFound"], json!([]), "{got}");
	}

	// Two threads so far: as many more as reach the limit, then one more.
	for n in 2..MAX_OBJECTS_IN_GET {
		store(dir.path(), &format!("n{n}"), "Other", "");
	}
	let got = call(&app, "Thread/get", json!({})).await;
	assert_eq!(
		got["list"].as_array().expect("list").len(),
		MAX_OBJECTS_IN_GET
	);
	store(dir.path(), "over", "Other", "");
	let got = respond(&app, "Thread/get", json!({"ids": null})).await;
	assert_eq!(got, json!(["error", {"type": "requestTooLarge"}, "c1"]));
}
