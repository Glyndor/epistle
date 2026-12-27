//! `Email/set` and `Mailbox/set` compare `ifInState` with the state the call
//! reports as `oldState` (RFC 8621 sections 2.5 and 4.6): a call that names
//! another state changes nothing, and calls that name the same state cannot
//! both pass. A `/set` call holds its account's turn while it runs.

use super::base::{TOKEN, request_with_body, test_state};
use super::jmap_copy_conditions::waits_for_the_turn;
use super::jmap_email_create::create;
use super::router;
use crate::api::jmap::set_lock::{SetLock, TURN_WAIT};
use crate::api::tests::sieve::jmap_sieve_support::ann_only_state;
use axum::Router;
use axum::http::StatusCode;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Barrier;

/// One method call as `alice`'s token; its response, `[name, arguments, callId]`.
async fn call(app: &Router, method: &str, args: Value) -> Value {
	let req = json!({ "methodCalls": [[method, args, "c1"]] });
	let (status, body) =
		request_with_body(app, "POST", "/jmap/api", Some(TOKEN.as_str()), Some(req)).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	body["methodResponses"][0].clone()
}

/// The keywords `Email/get` reports for the message `id`.
async fn keywords(app: &Router, id: &str) -> Value {
	let got = call(
		app,
		"Email/get",
		json!({ "accountId": "alice", "ids": [id] }),
	)
	.await;
	got[1]["list"][0]["keywords"].clone()
}

/// A router over an account `alice` with one message in it, and the id and
/// state of that message as its creation reports them.
async fn seeded(dir: &std::path::Path) -> (Router, String, Value) {
	std::fs::create_dir_all(dir.join("accounts").join("alice")).expect("mkdir");
	let app = router(test_state(dir, 0));
	let made = create(&app, json!({})).await;
	let id = made["created"]["e"]["id"].as_str().expect("id").to_string();
	(app, id, made["newState"].clone())
}

#[tokio::test]
async fn email_set_refuses_a_stale_state_and_changes_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, id, before) = seeded(dir.path()).await;

	// The state the client read is the current one: the update lands.
	let first = call(
		&app,
		"Email/set",
		json!({
			"accountId": "alice",
			"ifInState": before,
			"update": { (id.clone()): { "keywords": { "$seen": true } } },
		}),
	)
	.await;
	assert!(first[1]["updated"].get(&id).is_some(), "{first}");
	let after = first[1]["newState"].clone();
	assert_ne!(after, before, "{first}");

	// The same state again is stale: refused, and the keywords do not change.
	let stale = call(
		&app,
		"Email/set",
		json!({
			"accountId": "alice",
			"ifInState": before,
			"update": { (id.clone()): { "keywords": { "$flagged": true } } },
		}),
	)
	.await;
	assert_eq!(stale, json!(["error", { "type": "stateMismatch" }, "c1"]));
	assert_eq!(keywords(&app, &id).await, json!({ "$seen": true }));

	// The current state is accepted again.
	let current = call(
		&app,
		"Email/set",
		json!({
			"accountId": "alice",
			"ifInState": after,
			"update": { (id.clone()): { "keywords": { "$flagged": true } } },
		}),
	)
	.await;
	assert!(current[1]["updated"].get(&id).is_some(), "{current}");
	assert_eq!(keywords(&app, &id).await, json!({ "$flagged": true }));

	// A null `ifInState` is no condition.
	let null = call(
		&app,
		"Email/set",
		json!({
			"accountId": "alice",
			"ifInState": null,
			"update": { (id.clone()): { "keywords": { "$seen": true } } },
		}),
	)
	.await;
	assert!(null[1]["updated"].get(&id).is_some(), "{null}");
	assert_eq!(keywords(&app, &id).await, json!({ "$seen": true }));

	// A number is not a state: the call is refused as invalid, and changes nothing.
	let number = call(
		&app,
		"Email/set",
		json!({
			"accountId": "alice",
			"ifInState": 0,
			"update": { (id.clone()): { "keywords": { "$draft": true } } },
		}),
	)
	.await;
	assert_eq!(
		number,
		json!(["error", { "type": "invalidArguments" }, "c1"])
	);
	assert_eq!(keywords(&app, &id).await, json!({ "$seen": true }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_simultaneous_email_sets_naming_one_state_let_one_through() {
	for round in 0..10 {
		let dir = tempfile::tempdir().expect("tempdir");
		let (app, id, state) = seeded(dir.path()).await;
		let barrier = Arc::new(Barrier::new(2));
		let tasks: Vec<_> = ["$flagged", "$draft"]
			.into_iter()
			.map(|keyword| {
				let (app, id, state, barrier) =
					(app.clone(), id.clone(), state.clone(), barrier.clone());
				tokio::spawn(async move {
					barrier.wait().await;
					call(
						&app,
						"Email/set",
						json!({
							"accountId": "alice",
							"ifInState": state,
							"update": { (id): { "keywords": { (keyword): true } } },
						}),
					)
					.await
				})
			})
			.collect();
		let mut winners = 0;
		let mut refused = 0;
		for task in tasks {
			let response = task.await.expect("task");
			if response[1]["updated"].get(&id).is_some() {
				winners += 1;
			} else {
				assert_eq!(
					response,
					json!(["error", { "type": "stateMismatch" }, "c1"]),
					"round {round}"
				);
				refused += 1;
			}
		}
		assert_eq!((winners, refused), (1, 1), "round {round}");
	}
}

#[tokio::test]
async fn mailbox_set_refuses_a_stale_state_and_changes_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::create_dir_all(dir.path().join("accounts").join("alice")).expect("mkdir");
	let app = router(test_state(dir.path(), 0));
	let made = call(
		&app,
		"Mailbox/set",
		json!({
			"accountId": "alice",
			"create": { "w": { "name": "Work", "parentId": null } },
		}),
	)
	.await;
	assert_eq!(made[1]["created"]["w"]["id"], "Work", "{made}");
	let before = made[1]["newState"].clone();

	let first = call(
		&app,
		"Mailbox/set",
		json!({
			"accountId": "alice",
			"ifInState": before,
			"update": { "Work": { "name": "Renamed" } },
		}),
	)
	.await;
	assert!(first[1]["updated"].get("Work").is_some(), "{first}");

	// The same state again is stale: the second rename is refused and the
	// folder keeps the name the first one gave it.
	let stale = call(
		&app,
		"Mailbox/set",
		json!({
			"accountId": "alice",
			"ifInState": before,
			"update": { "Renamed": { "name": "Second" } },
		}),
	)
	.await;
	assert_eq!(stale, json!(["error", { "type": "stateMismatch" }, "c1"]));
	let got = call(&app, "Mailbox/get", json!({ "accountId": "alice" })).await;
	let ids: Vec<&Value> = got[1]["list"]
		.as_array()
		.expect("list")
		.iter()
		.map(|mailbox| &mailbox["id"])
		.collect();
	assert!(ids.contains(&&json!("Renamed")), "{got}");
	assert!(!ids.contains(&&json!("Second")), "{got}");

	let number = call(
		&app,
		"Mailbox/set",
		json!({
			"accountId": "alice",
			"ifInState": 0,
			"update": { "Renamed": { "name": "Third" } },
		}),
	)
	.await;
	assert_eq!(
		number,
		json!(["error", { "type": "invalidArguments" }, "c1"])
	);

	// A null `ifInState` is no condition.
	let null = call(
		&app,
		"Mailbox/set",
		json!({
			"accountId": "alice",
			"ifInState": null,
			"update": { "Renamed": { "name": "Third" } },
		}),
	)
	.await;
	assert!(null[1]["updated"].get("Renamed").is_some(), "{null}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_simultaneous_mailbox_sets_naming_one_state_let_one_through() {
	for round in 0..10 {
		let dir = tempfile::tempdir().expect("tempdir");
		std::fs::create_dir_all(dir.path().join("accounts").join("alice")).expect("mkdir");
		let app = router(test_state(dir.path(), 0));
		let made = call(
			&app,
			"Mailbox/set",
			json!({
				"accountId": "alice",
				"create": { "w": { "name": "Work", "parentId": null } },
			}),
		)
		.await;
		let before = made[1]["newState"].clone();
		let barrier = Arc::new(Barrier::new(2));
		let tasks: Vec<_> = ["Ann", "Bob"]
			.into_iter()
			.map(|name| {
				let (app, before, barrier) = (app.clone(), before.clone(), barrier.clone());
				tokio::spawn(async move {
					barrier.wait().await;
					call(
						&app,
						"Mailbox/set",
						json!({
							"accountId": "alice",
							"ifInState": before,
							"update": { "Work": { "name": name } },
						}),
					)
					.await
				})
			})
			.collect();
		let mut winners = 0;
		let mut refused = 0;
		for task in tasks {
			let response = task.await.expect("task");
			if response[1]["updated"].get("Work").is_some() {
				winners += 1;
			} else {
				assert_eq!(
					response,
					json!(["error", { "type": "stateMismatch" }, "c1"]),
					"round {round}"
				);
				refused += 1;
			}
		}
		assert_eq!((winners, refused), (1, 1), "round {round}");
	}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_set_call_waits_while_another_call_holds_its_account() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (state, _) = ann_only_state(dir.path(), &["read", "write"]);
	let turn = SetLock::take(&state.set_locks(), "ann", TURN_WAIT).expect("the turn is had");
	let call = json!(["Email/set", { "accountId": "ann" }, "c1"]);

	let response = waits_for_the_turn(dir.path(), (router(state), turn), "bob", call).await;

	assert_eq!(response[0], "Email/set", "{response}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_set_call_on_a_second_listener_waits_for_the_turn_of_the_first() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (state, _) = ann_only_state(dir.path(), &["read", "write"]);
	// The second listener serves a clone of the state the first one serves, so
	// the turns of both are the same.
	let second_listener = router(state.clone());
	let turn = SetLock::take(&state.set_locks(), "ann", TURN_WAIT).expect("the turn is had");
	let call = json!(["Email/set", { "accountId": "ann" }, "c1"]);

	let response = waits_for_the_turn(dir.path(), (second_listener, turn), "bob", call).await;

	assert_eq!(response[0], "Email/set", "{response}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_set_on_an_account_the_key_does_not_reach_is_refused_without_waiting_for_its_turn() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (state, secret) = ann_only_state(dir.path(), &["read", "write"]);
	let _turn = SetLock::take(&state.set_locks(), "bob", TURN_WAIT).expect("the turn is had");
	let app = router(state);
	let request = json!({
		"methodCalls": [["Email/set", { "accountId": "bob", "create": {} }, "c1"]],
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
		json!(["error", { "type": "accountNotFound" }, "c1"])
	);
}

/// `EmailSubmission/set` has the constant state `"0"`: a call naming that state
/// is accepted, and one naming any other state changes nothing.
#[tokio::test]
async fn email_submission_set_compares_with_its_constant_state() {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::create_dir_all(dir.path().join("accounts").join("alice")).expect("mkdir");
	let app = router(test_state(dir.path(), 0));
	let stale = call(
		&app,
		"EmailSubmission/set",
		json!({ "accountId": "alice", "ifInState": "not-a-state" }),
	)
	.await;
	assert_eq!(stale, json!(["error", { "type": "stateMismatch" }, "c1"]));

	let current = call(
		&app,
		"EmailSubmission/set",
		json!({ "accountId": "alice", "ifInState": "0" }),
	)
	.await;
	assert_eq!(current[0], "EmailSubmission/set", "{current}");
	assert_eq!(current[1]["oldState"], "0", "{current}");
}

/// `PushSubscription/set` has the constant state `"0"`: a call naming that state
/// is accepted, and one naming any other state changes nothing.
#[tokio::test]
async fn push_subscription_set_compares_with_its_constant_state() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = router(test_state(dir.path(), 0));
	let stale = call(
		&app,
		"PushSubscription/set",
		json!({ "ifInState": "not-a-state" }),
	)
	.await;
	assert_eq!(stale, json!(["error", { "type": "stateMismatch" }, "c1"]));

	let current = call(&app, "PushSubscription/set", json!({ "ifInState": "0" })).await;
	assert_eq!(current[0], "PushSubscription/set", "{current}");
	assert_eq!(current[1]["newState"], "0", "{current}");

	let number = call(&app, "PushSubscription/set", json!({ "ifInState": 0 })).await;
	assert_eq!(
		number,
		json!(["error", { "type": "invalidArguments" }, "c1"])
	);
}
