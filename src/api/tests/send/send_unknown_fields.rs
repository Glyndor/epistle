//! A field that `POST /api/v1/send` does not know is refused with a plain
//! text `422` that names it, and nothing is queued. The request, each
//! attachment and each inline part are all checked.

use super::super::base::{TOKEN, test_state};
use super::router;
use crate::storage::FsSpool;
use axum::http::StatusCode;
use serde_json::{Value, json};

/// The request every case starts from, before its one extra field.
pub(super) fn base() -> Value {
	json!({"from": "alice@example.org", "to": ["b@elsewhere.example"], "text": "x"})
}

/// `base` with `key` set to `value`.
pub(super) fn with(mut request: Value, key: &str, value: Value) -> Value {
	request[key] = value;
	request
}

/// Sends `body` as JSON and returns the status and the body as text, unparsed.
pub(super) async fn post_json(dir: &std::path::Path, body: Value) -> (StatusCode, String) {
	let app = router(test_state(dir, 0));
	let request = axum::http::Request::builder()
		.method("POST")
		.uri("/api/v1/send")
		.header(
			axum::http::header::AUTHORIZATION,
			format!("Bearer {}", TOKEN.as_str()),
		)
		.header(axum::http::header::CONTENT_TYPE, "application/json")
		.header(axum::http::header::ACCEPT, "text/plain")
		.body(axum::body::Body::from(body.to_string()))
		.expect("request");
	let response = tower::ServiceExt::oneshot(app, request)
		.await
		.expect("response");
	let status = response.status();
	let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
		.await
		.expect("body");
	(status, String::from_utf8_lossy(&bytes).into_owned())
}

/// Asserts that nothing was queued in `dir`.
pub(super) fn assert_nothing_queued(dir: &std::path::Path) {
	let spool = FsSpool::open(dir).expect("spool");
	assert!(spool.list().expect("list").is_empty());
}

#[tokio::test]
async fn a_misspelled_field_is_refused_by_name_and_nothing_is_queued() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (status, body) = post_json(dir.path(), with(base(), "subjet", json!("hola"))).await;
	assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
	assert!(body.contains("unknown field `subjet`"), "{body}");
	assert_nothing_queued(dir.path());
}

#[tokio::test]
async fn a_dry_run_refuses_an_unknown_field_too() {
	let dir = tempfile::tempdir().expect("tempdir");
	let request = with(with(base(), "dry_run", json!(true)), "track", json!(true));
	let (status, body) = post_json(dir.path(), request).await;
	assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
	assert!(body.contains("unknown field `track`"), "{body}");
	assert_nothing_queued(dir.path());
}

#[tokio::test]
async fn an_unknown_field_of_an_attachment_or_inline_part_is_refused() {
	let parts = [
		(
			"attachments",
			json!([{"name": "a.txt", "data": "aG9sYQ==", "filename": "a.txt"}]),
		),
		(
			"inline",
			json!([{"content_id": "c1", "data": "aG9sYQ==", "cid": "c1"}]),
		),
	];
	for (key, value) in parts {
		let dir = tempfile::tempdir().expect("tempdir");
		let (status, body) = post_json(dir.path(), with(base(), key, value)).await;
		assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{key}: {body}");
		assert!(body.contains("unknown field"), "{key}: {body}");
		assert_nothing_queued(dir.path());
	}
}

#[tokio::test]
async fn the_priority_alias_is_still_accepted() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (status, body) = post_json(dir.path(), with(base(), "priority", json!("high"))).await;
	assert_eq!(status, StatusCode::OK, "{body}");
}
