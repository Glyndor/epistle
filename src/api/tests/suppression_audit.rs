//! The trace the suppression routes leave: one line for each request that
//! changed a list, naming the list by its account's log id and never the
//! raw name, and a request that changed nothing writes none.

use std::net::SocketAddr;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use serde_json::json;
use tower::ServiceExt;

use crate::api::audit::tests::base::{audit_events, run_with_capture};
use crate::queue::SuppressionList;

use super::base::{TOKEN, test_state};
use super::router;

const SPAM: &str = "spam@example.org";

fn request(method: &str, uri: &str, body: Option<serde_json::Value>) -> Request<Body> {
	let builder = Request::builder()
		.method(method)
		.uri(uri)
		.extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))))
		.header(header::AUTHORIZATION, format!("Bearer {}", TOKEN.as_str()));
	match body {
		Some(json) => builder
			.header(header::CONTENT_TYPE, "application/json")
			.body(Body::from(json.to_string())),
		None => builder.body(Body::empty()),
	}
	.expect("request")
}

/// Remove `SPAM` from the list of `alice` once: one line, with the account
/// named by its log id and the client address.
#[tokio::test(flavor = "multi_thread")]
async fn removing_from_an_account_list_writes_one_line_for_the_changed_list() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = test_state(dir.path(), 0);
	// Held under `alice` only, while the account also answers to its address.
	SuppressionList::open(dir.path())
		.expect("list")
		.suppress_for("alice", SPAM);
	let app = router(state);
	let events = run_with_capture(async {
		let response = app
			.clone()
			.oneshot(request(
				"DELETE",
				&format!("/api/v1/suppression/{SPAM}?account=alice"),
				None,
			))
			.await
			.expect("response");
		assert_eq!(response.status(), StatusCode::OK);
	});
	let audit = audit_events(&events);
	assert_eq!(audit.len(), 1, "{events:?}");
	assert_eq!(
		audit[0].fields.get("event").map(String::as_str),
		Some("suppression.removed")
	);
	assert_eq!(
		audit[0].fields.get("list").map(String::as_str),
		Some(format!("account:{}", crate::log_id::account("alice")).as_str())
	);
	assert_eq!(
		audit[0].fields.get("client_ip").map(String::as_str),
		Some("127.0.0.1")
	);
}

/// Adding `SPAM` to the list of `alice` writes one line naming that list by
/// the log id of the account, with the key and the client address.
#[tokio::test(flavor = "multi_thread")]
async fn adding_to_an_account_list_writes_one_line_naming_the_account_by_log_id() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = test_state(dir.path(), 0);
	let app = router(state);
	let events = run_with_capture(async {
		let response = app
			.clone()
			.oneshot(request(
				"POST",
				"/api/v1/suppression?account=alice",
				Some(json!({ "address": SPAM })),
			))
			.await
			.expect("response");
		assert_eq!(response.status(), StatusCode::OK);
	});
	let audit = audit_events(&events);
	assert_eq!(audit.len(), 1, "{events:?}");
	assert_eq!(
		audit[0].fields.get("event").map(String::as_str),
		Some("suppression.added")
	);
	let list = format!("account:{}", crate::log_id::account("alice"));
	assert_eq!(
		audit[0].fields.get("list").map(String::as_str),
		Some(list.as_str())
	);
	assert!(
		!list.contains("alice:"),
		"the raw name is not the list: {list}"
	);
	assert_eq!(
		audit[0].fields.get("key").map(String::as_str),
		Some("configured-token")
	);
	assert_eq!(
		audit[0].fields.get("client_ip").map(String::as_str),
		Some("127.0.0.1")
	);
}

/// Removing an address that is on no list answers `200` and writes no line.
#[tokio::test(flavor = "multi_thread")]
async fn removing_an_address_on_no_list_writes_no_line() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = test_state(dir.path(), 0);
	let app = router(state);
	let events = run_with_capture(async {
		let response = app
			.clone()
			.oneshot(request(
				"DELETE",
				&format!("/api/v1/suppression/{SPAM}"),
				None,
			))
			.await
			.expect("response");
		assert_eq!(response.status(), StatusCode::OK);
	});
	assert!(audit_events(&events).is_empty(), "{events:?}");
}
