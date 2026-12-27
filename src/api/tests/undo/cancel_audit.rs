//! The audit line of a send taken back over the REST API: one line for the send
//! that is taken back, and none for a request that is refused.

use axum::http::StatusCode;
use serde_json::json;

use super::super::base::request_with_body;
use super::support::{ANN, BOB, rig, secret};
use crate::api::audit::tests::base::{audit_blob, audit_events, run_with_capture};

/// A message from `ann` to a remote recipient. None of it may reach the line.
fn message() -> serde_json::Value {
	json!({
		"from": "ann@example.org",
		"to": ["carol@remote.example"],
		"subject": "Quarterly-Subject-Marker",
		"text": "Body-Marker",
	})
}

#[tokio::test(flavor = "multi_thread")]
async fn taking_a_held_send_back_writes_one_line_naming_the_message_and_the_key() {
	let rig = rig(60, &[]);
	let (status, body) = request_with_body(
		&rig.app,
		"POST",
		"/api/v1/send",
		Some(&secret(ANN)),
		Some(message()),
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{body}");
	let id = body["queued"].as_str().expect("id").to_string();
	let path = format!("/api/v1/send/{id}");

	// A key of another account gets the answer for an id that does not exist,
	// and writes nothing.
	let events = run_with_capture(async {
		let (status, _) =
			request_with_body(&rig.app, "DELETE", &path, Some(&secret(BOB)), None).await;
		assert_eq!(status, StatusCode::NOT_FOUND);
	});
	assert!(audit_events(&events).is_empty(), "{events:?}");

	let events = run_with_capture(async {
		let (status, answer) =
			request_with_body(&rig.app, "DELETE", &path, Some(&secret(ANN)), None).await;
		assert_eq!(status, StatusCode::OK, "{answer}");
	});
	let audit = audit_events(&events);
	assert_eq!(audit.len(), 1, "{events:?}");
	let account = crate::log_id::account(ANN);
	assert_eq!(
		audit[0].fields.get("event").map(String::as_str),
		Some("send.cancelled")
	);
	assert_eq!(
		audit[0].fields.get("id").map(String::as_str),
		Some(id.as_str())
	);
	assert_eq!(
		audit[0].fields.get("account").map(String::as_str),
		Some(account.as_str())
	);
	assert_eq!(
		audit[0].fields.get("key").map(String::as_str),
		Some("ann-only")
	);
	assert_eq!(
		audit[0].fields.get("client_ip").map(String::as_str),
		Some("unknown")
	);
	let blob = audit_blob(&events);
	assert!(
		!blob.contains("carol@remote.example")
			&& !blob.contains("Quarterly-Subject-Marker")
			&& !blob.contains("Body-Marker"),
		"the audit carried the message: {blob}"
	);

	// The same send cannot be taken back twice, and the refusal writes no line.
	let events = run_with_capture(async {
		let (status, _) =
			request_with_body(&rig.app, "DELETE", &path, Some(&secret(ANN)), None).await;
		assert_eq!(status, StatusCode::NOT_FOUND);
	});
	assert!(audit_events(&events).is_empty(), "{events:?}");
}

/// A message of `ann` that the send delay holds: its id.
async fn held_send(rig: &super::support::Rig) -> String {
	let (status, body) = request_with_body(
		&rig.app,
		"POST",
		"/api/v1/send",
		Some(&secret(ANN)),
		Some(message()),
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{body}");
	body["queued"].as_str().expect("id").to_string()
}

/// `EmailSubmission/set` as `ann`, taking back the held send `id`: the method
/// response.
async fn cancel_over_jmap(app: &axum::Router, id: &str) -> serde_json::Value {
	let request = json!({
		"using": ["urn:ietf:params:jmap:submission"],
		"methodCalls": [["EmailSubmission/set", {
			"accountId": ANN,
			"update": { id: { "undoStatus": "canceled" } },
		}, "c2"]],
	});
	let (status, body) =
		request_with_body(app, "POST", "/jmap/api", Some(&secret(ANN)), Some(request)).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	body["methodResponses"][0][1].clone()
}

#[tokio::test(flavor = "multi_thread")]
async fn taking_a_held_send_back_over_jmap_writes_one_line_naming_the_message_and_the_key() {
	let rig = rig(60, &[]);
	let id = held_send(&rig).await;

	let mut answer = serde_json::Value::Null;
	let events = run_with_capture(async {
		answer = cancel_over_jmap(&rig.app, &id).await;
	});
	assert!(answer["updated"].get(&id).is_some(), "{answer}");
	let audit = audit_events(&events);
	assert_eq!(audit.len(), 1, "{events:?}");
	let account = crate::log_id::account(ANN);
	assert_eq!(
		audit[0].fields.get("event").map(String::as_str),
		Some("send.cancelled")
	);
	assert_eq!(
		audit[0].fields.get("id").map(String::as_str),
		Some(id.as_str())
	);
	assert_eq!(
		audit[0].fields.get("account").map(String::as_str),
		Some(account.as_str())
	);
	assert_eq!(
		audit[0].fields.get("key").map(String::as_str),
		Some("ann-only")
	);
	assert_eq!(
		audit[0].fields.get("client_ip").map(String::as_str),
		Some("unknown")
	);
	let blob = audit_blob(&events);
	assert!(
		!blob.contains("carol@remote.example")
			&& !blob.contains("Quarterly-Subject-Marker")
			&& !blob.contains("Body-Marker"),
		"the audit carried the message: {blob}"
	);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_send_already_handed_on_is_not_taken_back_over_jmap_and_writes_no_line() {
	let rig = rig(60, &[]);
	let id = held_send(&rig).await;
	rig.releaser.release_due(u64::MAX / 2).expect("pass");

	let mut answer = serde_json::Value::Null;
	let events = run_with_capture(async {
		answer = cancel_over_jmap(&rig.app, &id).await;
	});
	assert_eq!(
		answer["notUpdated"][&id]["type"], "cannotUnsend",
		"{answer}"
	);
	assert!(audit_events(&events).is_empty(), "{events:?}");
}
