//! `Email/copy` (RFC 8620 section 5.4): the states the call names are checked
//! before anything changes, for the source and for the destination account,
//! and the copies of two calls that cross, or that copy into one account, all
//! land.

use super::base::{TOKEN, request_with_body};
use super::router;
use crate::api::jmap::set_lock::{SetLock, TURN_WAIT};
use crate::api::tests::sieve::jmap_sieve_support::{ann_only, ann_only_state};
use crate::imap::mailbox;
use crate::storage::MessageCrypto;
use axum::Router;
use axum::http::StatusCode;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Barrier;

/// One `Email/copy` call as the configured token; its response, `[name,
/// arguments, callId]`.
pub(super) async fn copy(app: &Router, args: Value) -> Value {
	let req = json!({ "methodCalls": [["Email/copy", args, "c1"]] });
	let (status, body) =
		request_with_body(app, "POST", "/jmap/api", Some(TOKEN.as_str()), Some(req)).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	body["methodResponses"][0].clone()
}

/// The `Email` state of `account`, as `Email/get` reports it.
pub(super) async fn state_of(app: &Router, account: &str) -> Value {
	let req = json!({ "methodCalls": [["Email/get", { "accountId": account, "ids": [] }, "c1"]] });
	let (_, body) =
		request_with_body(app, "POST", "/jmap/api", Some(TOKEN.as_str()), Some(req)).await;
	body["methodResponses"][0][1]["state"].clone()
}

/// A message in the Inbox of `account`: its id.
pub(super) fn seed(dir: &std::path::Path, account: &str) -> String {
	mailbox::append(
		dir,
		account,
		"INBOX",
		&[],
		b"Subject: seeded\r\n\r\nbody\r\n",
		&MessageCrypto::disabled(),
	)
	.expect("append")
	.to_string()
}

/// The number of messages in the Inbox of `account`.
pub(super) fn inbox_count(dir: &std::path::Path, account: &str) -> usize {
	mailbox::Snapshot::open(dir, account, "INBOX", &MessageCrypto::disabled())
		.expect("snapshot")
		.messages()
		.count()
}

/// The arguments of a copy of `id` from `from` into `to`, with `extra` added.
pub(super) fn copy_args(from: &str, to: &str, id: &str, extra: Value) -> Value {
	let mut args = json!({
		"accountId": to,
		"fromAccountId": from,
		"create": { "k": { "id": id, "mailboxIds": { "INBOX": true } } },
	});
	args.as_object_mut()
		.expect("object")
		.extend(extra.as_object().expect("object").clone());
	args
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn copy_checks_the_state_of_the_destination_before_it_copies() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = seed(dir.path(), "ann");
	let (app, _) = ann_only(dir.path(), &["read", "write"]);
	let before = state_of(&app, "bob").await;

	// The state the client read is the current one: the copy lands.
	let first = copy(
		&app,
		copy_args("ann", "bob", &id, json!({ "ifInState": before })),
	)
	.await;
	assert!(first[1]["created"].get("k").is_some(), "{first}");
	assert_eq!(inbox_count(dir.path(), "bob"), 1);

	// The same state again is stale: refused, and nothing is copied.
	let stale = copy(
		&app,
		copy_args("ann", "bob", &id, json!({ "ifInState": before })),
	)
	.await;
	assert_eq!(stale, json!(["error", { "type": "stateMismatch" }, "c1"]));
	assert_eq!(inbox_count(dir.path(), "bob"), 1);

	// The state the last copy reports is accepted.
	let after = first[1]["newState"].clone();
	let current = copy(
		&app,
		copy_args("ann", "bob", &id, json!({ "ifInState": after })),
	)
	.await;
	assert!(current[1]["created"].get("k").is_some(), "{current}");
	assert_eq!(inbox_count(dir.path(), "bob"), 2);

	// A null is no condition.
	let null = copy(
		&app,
		copy_args("ann", "bob", &id, json!({ "ifInState": null })),
	)
	.await;
	assert!(null[1]["created"].get("k").is_some(), "{null}");
	assert_eq!(inbox_count(dir.path(), "bob"), 3);

	// A number is not a state: the call is invalid, and nothing is copied.
	let number = copy(
		&app,
		copy_args("ann", "bob", &id, json!({ "ifInState": 0 })),
	)
	.await;
	assert_eq!(
		number,
		json!(["error", { "type": "invalidArguments" }, "c1"])
	);
	assert_eq!(inbox_count(dir.path(), "bob"), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn copy_checks_the_state_of_the_source_before_it_copies() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = seed(dir.path(), "ann");
	// Bob starts with one message of his own.
	let other = seed(dir.path(), "bob");
	let (app, _) = ann_only(dir.path(), &["read", "write"]);
	let before = state_of(&app, "ann").await;

	// The state the client read is the current one: the copy lands.
	let first = copy(
		&app,
		copy_args("ann", "bob", &id, json!({ "ifFromInState": before })),
	)
	.await;
	assert!(first[1]["created"].get("k").is_some(), "{first}");
	assert_eq!(inbox_count(dir.path(), "bob"), 2);

	// A copy from bob into ann changes the state of ann.
	let into_ann = copy(&app, copy_args("bob", "ann", &other, json!({}))).await;
	assert!(into_ann[1]["created"].get("k").is_some(), "{into_ann}");
	assert_eq!(inbox_count(dir.path(), "ann"), 2);

	// The state read before that change is stale: refused, and nothing is copied.
	let stale = copy(
		&app,
		copy_args("ann", "bob", &id, json!({ "ifFromInState": before })),
	)
	.await;
	assert_eq!(stale, json!(["error", { "type": "stateMismatch" }, "c1"]));
	assert_eq!(inbox_count(dir.path(), "bob"), 2);

	// The state ann reports now is accepted.
	let now = state_of(&app, "ann").await;
	let current = copy(
		&app,
		copy_args("ann", "bob", &id, json!({ "ifFromInState": now })),
	)
	.await;
	assert!(current[1]["created"].get("k").is_some(), "{current}");
	assert_eq!(inbox_count(dir.path(), "bob"), 3);

	// A null is no condition.
	let null = copy(
		&app,
		copy_args("ann", "bob", &id, json!({ "ifFromInState": null })),
	)
	.await;
	assert!(null[1]["created"].get("k").is_some(), "{null}");
	assert_eq!(inbox_count(dir.path(), "bob"), 4);

	// A number is not a state: the call is invalid, and nothing is copied.
	let number = copy(
		&app,
		copy_args("ann", "bob", &id, json!({ "ifFromInState": 0 })),
	)
	.await;
	assert_eq!(
		number,
		json!(["error", { "type": "invalidArguments" }, "c1"])
	);
	assert_eq!(inbox_count(dir.path(), "bob"), 4);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn copy_that_destroys_its_originals_checks_the_state_of_the_source() {
	let dir = tempfile::tempdir().expect("tempdir");
	let original = seed(dir.path(), "ann");
	let other = seed(dir.path(), "bob");
	let (app, _) = ann_only(dir.path(), &["read", "write"]);
	let destroy =
		|state: Value| json!({ "onSuccessDestroyOriginal": true, "destroyFromIfInState": state });

	// A number is not a state: the call is invalid before anything moves.
	let number = copy(&app, copy_args("ann", "bob", &original, destroy(json!(0)))).await;
	assert_eq!(
		number,
		json!(["error", { "type": "invalidArguments" }, "c1"])
	);
	assert_eq!(inbox_count(dir.path(), "ann"), 1);
	assert_eq!(inbox_count(dir.path(), "bob"), 1);

	// A copy from bob into ann changes the state of ann, so the state read
	// before it is stale.
	let before = state_of(&app, "ann").await;
	let into_ann = copy(&app, copy_args("bob", "ann", &other, json!({}))).await;
	let into_ann_id = into_ann[1]["created"]["k"]["id"]
		.as_str()
		.expect("id")
		.to_string();
	assert_eq!(inbox_count(dir.path(), "ann"), 2);
	let stale = copy(&app, copy_args("ann", "bob", &original, destroy(before))).await;
	assert_eq!(stale, json!(["error", { "type": "stateMismatch" }, "c1"]));
	assert_eq!(inbox_count(dir.path(), "ann"), 2);
	assert_eq!(inbox_count(dir.path(), "bob"), 1);

	// The state ann reports now is accepted: the copy lands and its original is
	// destroyed.
	let now = state_of(&app, "ann").await;
	let current = copy(&app, copy_args("ann", "bob", &original, destroy(now))).await;
	assert!(current[1]["created"].get("k").is_some(), "{current}");
	assert_eq!(current[1]["destroyed"], json!([original]), "{current}");
	assert_eq!(current[1]["notDestroyed"], json!({}), "{current}");
	assert_eq!(inbox_count(dir.path(), "ann"), 1);
	assert_eq!(inbox_count(dir.path(), "bob"), 2);

	// A null is no condition: the copy in ann goes too.
	let null = copy(
		&app,
		copy_args("ann", "bob", &into_ann_id, destroy(Value::Null)),
	)
	.await;
	assert!(null[1]["created"].get("k").is_some(), "{null}");
	assert_eq!(null[1]["destroyed"], json!([into_ann_id]), "{null}");
	assert_eq!(inbox_count(dir.path(), "ann"), 0);
	assert_eq!(inbox_count(dir.path(), "bob"), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_copies_that_cross_both_land() {
	for round in 0..10 {
		let dir = tempfile::tempdir().expect("tempdir");
		let (in_ann, in_bob) = (seed(dir.path(), "ann"), seed(dir.path(), "bob"));
		let (app, _) = ann_only(dir.path(), &["read", "write"]);
		let barrier = Arc::new(Barrier::new(2));
		let crossed = [("ann", "bob", in_ann), ("bob", "ann", in_bob)].map(|(from, to, id)| {
			let (app, barrier) = (app.clone(), barrier.clone());
			tokio::spawn(async move {
				barrier.wait().await;
				copy(&app, copy_args(from, to, &id, json!({}))).await
			})
		});
		for task in crossed {
			let response = task.await.expect("task");
			assert!(
				response[1]["created"].get("k").is_some(),
				"round {round}: {response}"
			);
		}
		assert_eq!(inbox_count(dir.path(), "ann"), 2, "round {round}");
		assert_eq!(inbox_count(dir.path(), "bob"), 2, "round {round}");
	}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_copy_into_the_same_account_takes_its_turn_once() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = seed(dir.path(), "ann");
	let (app, _) = ann_only(dir.path(), &["read", "write"]);
	let response = copy(&app, copy_args("ann", "ann", &id, json!({}))).await;
	assert!(response[1]["created"].get("k").is_some(), "{response}");
	assert_eq!(inbox_count(dir.path(), "ann"), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_copy_waits_for_the_turn_of_its_destination_before_it_copies() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = seed(dir.path(), "ann");
	let (state, _) = ann_only_state(dir.path(), &["read", "write"]);
	let turn = SetLock::take(&state.set_locks(), "bob", TURN_WAIT).expect("the turn is had");
	let app = router(state);
	let before = state_of(&app, "bob").await;
	let args = copy_args("ann", "bob", &id, json!({ "ifInState": before }));
	let waiting = app.clone();
	let pending = tokio::spawn(async move { copy(&waiting, args).await });

	tokio::time::sleep(Duration::from_millis(300)).await;
	assert!(
		!pending.is_finished(),
		"the copy ran while another call held the destination"
	);
	assert_eq!(inbox_count(dir.path(), "bob"), 0);
	drop(turn);

	let response = pending.await.expect("task");
	assert!(response[1]["created"].get("k").is_some(), "{response}");
	assert_eq!(inbox_count(dir.path(), "bob"), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_copy_waits_for_the_turn_of_its_source_before_it_checks_the_state() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = seed(dir.path(), "ann");
	let (state, _) = ann_only_state(dir.path(), &["read", "write"]);
	let turn = SetLock::take(&state.set_locks(), "ann", TURN_WAIT).expect("the turn is had");
	let args = copy_args("ann", "bob", &id, json!({ "ifFromInState": "not-a-state" }));
	let call = json!(["Email/copy", args, "c1"]);

	let response = waits_for_the_turn(dir.path(), (router(state), turn), "bob", call).await;

	assert_eq!(
		response,
		json!(["error", { "type": "stateMismatch" }, "c1"])
	);
	assert_eq!(inbox_count(dir.path(), "bob"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_copy_from_an_account_the_key_does_not_reach_is_refused_without_waiting_for_its_turn() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = seed(dir.path(), "bob");
	let (state, secret) = ann_only_state(dir.path(), &["read", "write"]);
	let _turn = SetLock::take(&state.set_locks(), "bob", TURN_WAIT).expect("the turn is had");
	let app = router(state);
	let request = json!({
		"methodCalls": [["Email/copy", copy_args("bob", "ann", &id, json!({})), "c1"]],
	});

	let (status, body) = tokio::time::timeout(
		Duration::from_secs(5),
		request_with_body(&app, "POST", "/jmap/api", Some(&secret), Some(request)),
	)
	.await
	.expect("the refusal does not wait for the turn of bob");
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(
		body["methodResponses"][0],
		json!(["error", { "type": "fromAccountNotFound" }, "c1"])
	);
	assert_eq!(inbox_count(dir.path(), "bob"), 1);
}

/// The identifier `name` holds.
fn identifier(state: &crate::api::ApiState, name: &str) -> String {
	// As the server does at its start.
	state
		.store()
		.assign_account_ids()
		.expect("identifiers are issued");
	state
		.store()
		.account_id(name)
		.expect("the account holds an identifier")
		.to_string()
}

/// Send `Mailbox/set` on `other`, then `call`, to `app` in one request, while
/// `turn` is held: `call` does not run until the turn is given back. The
/// mailbox the first call makes says that the request is past its
/// authentication, so the wait that follows is on `call` alone.
pub(super) async fn waits_for_the_turn(
	dir: &std::path::Path,
	(app, turn): (Router, SetLock),
	other: &str,
	call: Value,
) -> Value {
	let marker = json!(["Mailbox/set",
		{ "accountId": other, "create": { "m": { "name": "Marker", "parentId": null } } }, "m"]);
	let request = json!({ "methodCalls": [marker, call] });
	let pending = tokio::spawn(async move {
		request_with_body(
			&app,
			"POST",
			"/jmap/api",
			Some(TOKEN.as_str()),
			Some(request),
		)
		.await
	});
	while !mailbox::exists(dir, other, "Marker") {
		assert!(
			!pending.is_finished(),
			"the request ended without its first call"
		);
		tokio::time::sleep(Duration::from_millis(10)).await;
	}

	tokio::time::sleep(Duration::from_millis(300)).await;
	assert!(
		!pending.is_finished(),
		"the call ran while another call held its account"
	);
	drop(turn);

	let (_, body) = pending.await.expect("task");
	body["methodResponses"][1].clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_set_by_identifier_waits_for_the_turn_taken_under_the_name() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (state, _) = ann_only_state(dir.path(), &["read", "write"]);
	let ann = identifier(&state, "ann");
	let call = json!(["Email/set", { "accountId": ann }, "c1"]);

	let turn = SetLock::take(&state.set_locks(), "ann", TURN_WAIT).expect("the turn is had");

	let response = waits_for_the_turn(dir.path(), (router(state), turn), "bob", call).await;

	assert_eq!(response[0], "Email/set", "{response}");
	assert_eq!(response[1]["accountId"], ann, "{response}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_copy_by_identifier_waits_for_the_turns_taken_under_the_names() {
	// The turn of the destination, then that of the source.
	for (held, other) in [("bob", "ann"), ("ann", "bob")] {
		let dir = tempfile::tempdir().expect("tempdir");
		let id = seed(dir.path(), "ann");
		let (state, _) = ann_only_state(dir.path(), &["read", "write"]);
		let args = copy_args(
			&identifier(&state, "ann"),
			&identifier(&state, "bob"),
			&id,
			json!({}),
		);
		let call = json!(["Email/copy", args, "c1"]);

		let turn = SetLock::take(&state.set_locks(), held, TURN_WAIT).expect("the turn is had");

		let response = waits_for_the_turn(dir.path(), (router(state), turn), other, call).await;

		assert!(response[1]["created"].get("k").is_some(), "{response}");
		assert_eq!(inbox_count(dir.path(), "bob"), 1);
	}
}
