//! The trace `POST /api/v1/accounts` leaves: a created account writes its
//! creation and the password it is born with, both with the client address,
//! and a request that is refused writes nothing and stores nothing.

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use serde_json::json;
use std::net::SocketAddr;
use tower::ServiceExt;

use crate::api::audit::tests::base::{audit_events, run_with_capture};

use super::base::{TOKEN, test_state};
use super::router;
use crate::test_support::fixtures;

fn create(name: &str, password: &str) -> Request<Body> {
	Request::builder()
		.method("POST")
		.uri("/api/v1/accounts")
		.extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 40000))))
		.header(header::AUTHORIZATION, format!("Bearer {}", TOKEN.as_str()))
		.header(header::CONTENT_TYPE, "application/json")
		.body(Body::from(
			json!({
				"name": name,
				"addresses": [format!("{name}@example.org")],
				"password": password,
			})
			.to_string(),
		))
		.expect("request")
}

#[tokio::test(flavor = "multi_thread")]
async fn creating_an_account_writes_created_then_password_reset_with_the_client() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = test_state(dir.path(), 0);
	let app = router(state.clone());
	let events = run_with_capture(async {
		let response = app
			.clone()
			.oneshot(create("carol", fixtures::password()))
			.await
			.expect("response");
		assert_eq!(response.status(), StatusCode::OK);
	});
	let audit = audit_events(&events);
	let kinds: Vec<&str> = audit
		.iter()
		.map(|event| event.fields.get("event").map_or("", String::as_str))
		.collect();
	assert_eq!(
		kinds,
		["account.created", "account.password_reset"],
		"{events:?}"
	);
	for event in &audit {
		assert_eq!(
			event.fields.get("account").map(String::as_str),
			Some(crate::log_id::account("carol").as_str())
		);
		assert_eq!(
			event.fields.get("client_ip").map(String::as_str),
			Some("127.0.0.1")
		);
	}
}

/// A name that is taken and a password the policy refuses both answer with an
/// error, write no audit line and store nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_creation_writes_no_line_and_stores_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = test_state(dir.path(), 0);
	let app = router(state.clone());
	let accounts_before = state.accounts().len();
	let events = run_with_capture(async {
		for (name, password) in [
			("alice", fixtures::password().to_string()),
			("dave", "short".to_string()),
		] {
			let response = app
				.clone()
				.oneshot(create(name, &password))
				.await
				.expect("response");
			assert!(
				!response.status().is_success(),
				"{name}: {}",
				response.status()
			);
		}
	});
	assert!(audit_events(&events).is_empty(), "{events:?}");
	assert_eq!(state.accounts().len(), accounts_before);
	assert!(
		!state
			.accounts()
			.iter()
			.any(|account| account.name == "dave")
	);
}
