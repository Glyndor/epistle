//! `Email/copy` with `onSuccessDestroyOriginal`: an original is destroyed once,
//! and only when a copy of it was made, under retention it is archived, and a
//! flag that is not a boolean refuses the call.

use super::base::{TOKEN, request_with_body, test_state};
use super::jmap_copy_conditions::{copy, copy_args, inbox_count, seed, state_of};
use super::router;
use crate::api::tests::sieve::jmap_sieve_support::ann_only_state;
use crate::imap::mailbox;
use crate::storage::MessageCrypto;
use axum::Router;
use axum::http::StatusCode;
use serde_json::{Value, json};

/// The `Email` object `id` of alice, as `Email/get` answers it.
async fn email_of(app: &Router, id: &str) -> Value {
	let req =
		json!({ "methodCalls": [["Email/get", { "accountId": "alice", "ids": [id] }, "c1"]] });
	let (_, body) =
		request_with_body(app, "POST", "/jmap/api", Some(TOKEN.as_str()), Some(req)).await;
	body["methodResponses"][0][1]["list"][0].clone()
}

/// Alice's `Email/copy` of `original` into her Inbox, with each of `creates`
/// (copy id, source id) and the destroy of the original, as one call.
async fn copy_and_destroy(app: &Router, original: &str, creates: &[(&str, &str)]) -> Value {
	let state = state_of(app, "alice").await;
	let mut args = copy_args(
		"alice",
		"alice",
		original,
		json!({
			"onSuccessDestroyOriginal": true,
			"destroyFromIfInState": state,
		}),
	);
	args["create"] = creates
		.iter()
		.map(|(key, id)| {
			(
				key.to_string(),
				json!({ "id": id, "mailboxIds": { "INBOX": true } }),
			)
		})
		.collect();
	copy(app, args).await
}

#[tokio::test]
async fn a_copy_that_fails_for_one_id_destroys_only_the_original_of_the_copy_made() {
	let dir = tempfile::tempdir().expect("tempdir");
	let original = seed(dir.path(), "alice");
	let app = router(test_state(dir.path(), 0));

	let answer = copy_and_destroy(
		&app,
		&original,
		&[("c1", original.as_str()), ("c2", "missing")],
	)
	.await;

	assert!(answer[1]["created"]["c1"]["id"].is_string(), "{answer}");
	assert_eq!(
		answer[1]["notCreated"]["c2"]["type"], "notFound",
		"{answer}"
	);
	assert_eq!(answer[1]["destroyed"], json!([original]), "{answer}");
	assert_eq!(answer[1]["notDestroyed"], json!({}), "{answer}");
	assert_eq!(
		inbox_count(dir.path(), "alice"),
		1,
		"the copy stays and the original is gone"
	);
}

#[tokio::test]
async fn a_copy_of_one_original_twice_destroys_it_once() {
	let dir = tempfile::tempdir().expect("tempdir");
	let original = seed(dir.path(), "alice");
	let app = router(test_state(dir.path(), 0));

	let answer = copy_and_destroy(
		&app,
		&original,
		&[("c1", original.as_str()), ("c2", original.as_str())],
	)
	.await;

	assert!(answer[1]["created"]["c1"]["id"].is_string(), "{answer}");
	assert!(answer[1]["created"]["c2"]["id"].is_string(), "{answer}");
	assert_eq!(answer[1]["destroyed"], json!([original]), "{answer}");
	assert_eq!(answer[1]["notDestroyed"], json!({}), "{answer}");
	assert_eq!(inbox_count(dir.path(), "alice"), 2, "both copies stay");
}

#[tokio::test]
async fn a_copy_into_another_mailbox_of_the_same_account_keeps_the_thread() {
	let dir = tempfile::tempdir().expect("tempdir");
	let original = seed(dir.path(), "alice");
	let app = router(test_state(dir.path(), 0));
	let thread = email_of(&app, &original).await["threadId"].clone();
	let state = state_of(&app, "alice").await;
	let args = copy_args(
		"alice",
		"alice",
		&original,
		json!({
			"onSuccessDestroyOriginal": true,
			"destroyFromIfInState": state,
			"create": { "c1": { "id": original, "mailboxIds": { "Work": true } } },
		}),
	);

	let answer = copy(&app, args).await;

	assert_eq!(answer[1]["created"]["c1"]["threadId"], thread, "{answer}");
	assert_eq!(answer[1]["destroyed"], json!([original]), "{answer}");
	assert_eq!(
		inbox_count(dir.path(), "alice"),
		0,
		"the original left the Inbox"
	);
	let work = mailbox::Snapshot::open(dir.path(), "alice", "Work", &MessageCrypto::disabled())
		.expect("snapshot")
		.messages()
		.count();
	assert_eq!(work, 1, "the copy is in Work");
}

#[tokio::test]
async fn a_destroy_of_the_original_under_retention_archives_it_and_the_copy_stays() {
	let dir = tempfile::tempdir().expect("tempdir");
	let original = seed(dir.path(), "alice");
	let app = router(test_state(dir.path(), 0).with_deleted_retention_days(30));

	let answer = copy_and_destroy(&app, &original, &[("c1", original.as_str())]).await;

	assert_eq!(answer[1]["destroyed"], json!([original]), "{answer}");
	let account = dir.path().join("accounts").join("alice");
	assert!(
		account
			.join(".archive")
			.join(format!("{original}.eml"))
			.exists(),
		"the original is archived under retention"
	);
	assert_eq!(
		inbox_count(dir.path(), "alice"),
		1,
		"the copy is in the Inbox"
	);
}

#[tokio::test]
async fn a_destroy_flag_that_is_not_a_boolean_refuses_the_call_and_copies_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let original = seed(dir.path(), "alice");
	let app = router(test_state(dir.path(), 0));
	let args = copy_args(
		"alice",
		"alice",
		&original,
		json!({ "onSuccessDestroyOriginal": "yes" }),
	);

	let answer = copy(&app, args).await;

	assert_eq!(
		answer,
		json!(["error", { "type": "invalidArguments" }, "c1"]),
		"{answer}"
	);
	assert_eq!(inbox_count(dir.path(), "alice"), 1, "nothing was copied");
}

#[tokio::test]
async fn a_source_whose_key_does_not_read_mail_is_not_found_and_nothing_is_copied() {
	let dir = tempfile::tempdir().expect("tempdir");
	let original = seed(dir.path(), "ann");
	let (state, secret) = ann_only_state(dir.path(), &["write"]);
	let app: Router = router(state);
	let request = json!({
		"methodCalls": [["Email/copy", copy_args("ann", "ann", &original, json!({})), "c1"]],
	});

	let (status, body) =
		request_with_body(&app, "POST", "/jmap/api", Some(&secret), Some(request)).await;

	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(
		body["methodResponses"][0],
		json!(["error", { "type": "fromAccountNotFound" }, "c1"])
	);
	assert_eq!(inbox_count(dir.path(), "ann"), 1, "nothing was copied");
}
