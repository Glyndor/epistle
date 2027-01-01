//! `POST /api/v1/send` refuses a To, Cc or Bcc address that does not parse with
//! `400 invalid_input`, naming every such address as the client wrote it
//! (at most ten, each cut to 320 characters), before anything is reserved,
//! charged, held or stored.

use super::base::{TOKEN, request_with_body};
use super::router;
use super::send_unknown_recipient::{account, alice_only, queued, send_to, state_with};
use axum::http::StatusCode;

/// A send from alice with the given extra fields (`cc`, `bcc`, ...).
async fn send_with(
	app: &axum::Router,
	extra: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
	let mut body = serde_json::json!({
		"from": "alice@example.org",
		"to": ["alice@example.org"],
		"subject": "hi",
		"text": "body"
	});
	body.as_object_mut()
		.expect("object")
		.extend(extra.as_object().expect("object").clone());
	request_with_body(
		app,
		"POST",
		"/api/v1/send",
		Some(TOKEN.as_str()),
		Some(body),
	)
	.await
}

#[tokio::test]
async fn a_malformed_recipient_with_a_good_one_is_refused_before_anything_is_stored() {
	let dir = tempfile::tempdir().expect("tempdir");
	// A cap of two new recipients: the refused request must not use any of it.
	let state = state_with(
		dir.path(),
		&["example.org"],
		vec![account("alice", "example.org", None)],
	)
	.with_correspondents(crate::storage::CorrespondentStore::open(dir.path()).expect("store"))
	.with_new_recipients_per_day(Some(2));
	let app = router(state);

	let (status, body) = send_to(&app, &["alice@example.org", "not-an-address"]).await;

	assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
	assert_eq!(body["error"]["code"], "invalid_input", "{body}");
	assert_eq!(
		body["error"]["message"],
		"Invalid recipient address: not-an-address: not-an-address has no @.",
		"{body}"
	);
	assert_eq!(queued(dir.path()), 0, "no queue entry");
	assert!(
		super::send_outbound::alice_messages(dir.path()).is_empty(),
		"no copy in Sent and no delivery"
	);

	// The two new recipients still fit the cap: the refusal used none of it.
	let (status, body) = send_to(&app, &["bob@elsewhere.example", "carol@elsewhere.example"]).await;
	assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn one_malformed_address_is_named_with_its_reason() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = router(alice_only(dir.path()));

	let (status, body) = send_to(&app, &["a..b@elsewhere.example"]).await;

	assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
	assert_eq!(body["error"]["code"], "invalid_input", "{body}");
	assert_eq!(
		body["error"]["message"],
		"Invalid recipient address: a..b@elsewhere.example: consecutive dots in the local part.",
		"{body}"
	);
	assert_eq!(queued(dir.path()), 0, "no queue entry");
}

#[tokio::test]
async fn a_malformed_cc_and_a_malformed_bcc_are_named() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = router(alice_only(dir.path()));

	let (status, body) = send_with(
		&app,
		serde_json::json!({ "cc": ["two@@example.org"], "bcc": ["x y@example.org"] }),
	)
	.await;

	assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
	assert_eq!(body["error"]["code"], "invalid_input", "{body}");
	assert_eq!(
		body["error"]["message"], "Invalid recipient addresses: two@@example.org, x y@example.org.",
		"{body}"
	);
	assert_eq!(queued(dir.path()), 0, "no queue entry");
}

#[tokio::test]
async fn a_recipient_with_a_line_break_is_named_on_one_line() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = router(alice_only(dir.path()));

	let (status, body) = send_to(&app, &["bad\r\nInjected@example.org"]).await;

	assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
	let message = body["error"]["message"].as_str().expect("message");
	assert_eq!(
		message, "Header fields must not contain CR or LF or exceed 1000 bytes.",
		"{body}"
	);
	assert!(!message.contains('\r') && !message.contains('\n'), "{body}");
	assert_eq!(queued(dir.path()), 0, "no queue entry");
}

#[tokio::test]
async fn fifteen_malformed_recipients_name_ten_and_count_the_rest() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = router(alice_only(dir.path()));
	// The first is longer than 320 characters, so it is cut in the answer.
	let long = format!("{}@@example.org", "a".repeat(400));
	let mut to: Vec<String> = vec![long];
	to.extend((2..=15).map(|i| format!("bad{i:02}@@example.org")));

	let (status, body) = request_with_body(
		&app,
		"POST",
		"/api/v1/send",
		Some(TOKEN.as_str()),
		Some(serde_json::json!({
			"from": "alice@example.org",
			"to": to,
			"subject": "hi",
			"text": "body"
		})),
	)
	.await;

	assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
	let cut = format!("{}\u{2026}", "a".repeat(320));
	let named: Vec<String> = std::iter::once(cut)
		.chain((2..=10).map(|i| format!("bad{i:02}@@example.org")))
		.collect();
	assert_eq!(
		body["error"]["message"],
		format!(
			"Invalid recipient addresses: {} and 5 more.",
			named.join(", ")
		),
		"{body}"
	);
	assert_eq!(queued(dir.path()), 0, "no queue entry");
}
