//! A password write that gets no place in the derivation gate is refused with
//! `429` and `Retry-After` before anything is hashed, and creates nothing; with
//! a place it is written as before. A write that gives up its wait, or whose
//! client goes away during the hash, gives its place back.

use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use serde_json::json;
use tower::ServiceExt;

use super::base::{TOKEN, test_state};
use super::router;
use crate::directory_store::DynamicAccount;
use crate::test_support::fixtures;
use crate::util::secret::Secret;

fn create_request(name: &str) -> Request<Body> {
	Request::builder()
		.method("POST")
		.uri("/api/v1/accounts")
		.header(header::AUTHORIZATION, format!("Bearer {}", TOKEN.as_str()))
		.header(header::CONTENT_TYPE, "application/json")
		.body(Body::from(
			json!({
				"name": name,
				"addresses": [format!("{name}@example.org")],
				"password": fixtures::password(),
			})
			.to_string(),
		))
		.expect("request")
}

#[tokio::test]
async fn a_password_write_with_no_place_is_refused_with_retry_after_and_creates_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = test_state(dir.path(), 0).with_password_gate(0, 0);
	let app = router(state.clone());
	let response = app
		.clone()
		.oneshot(create_request("carol"))
		.await
		.expect("response");
	assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
	assert_eq!(
		response
			.headers()
			.get(header::RETRY_AFTER)
			.and_then(|value| value.to_str().ok()),
		Some("1")
	);
	assert!(
		!state
			.accounts()
			.iter()
			.any(|account| account.name == "carol")
	);
}

#[tokio::test]
async fn a_password_write_with_a_place_is_written_as_before() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = test_state(dir.path(), 0).with_password_gate(1, 1);
	let app = router(state.clone());
	let response = app
		.clone()
		.oneshot(create_request("carol"))
		.await
		.expect("response");
	assert_eq!(response.status(), StatusCode::OK);
	assert!(
		state
			.accounts()
			.iter()
			.any(|account| account.name == "carol")
	);
}

/// A password change with no place in the derivation gate is refused with
/// `429` and `Retry-After`, and the stored password stays as it was.
#[tokio::test]
async fn a_password_change_with_no_place_is_refused_and_keeps_the_password() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = test_state(dir.path(), 0);
	state
		.store()
		.add(
			DynamicAccount::with_password(
				"carol".to_string(),
				vec!["carol@example.org".to_string()],
				fixtures::password(),
				&crate::password::Policy::ASCII_ONLY,
				true,
			)
			.expect("carol"),
		)
		.expect("add carol");
	let state = state.with_password_gate(0, 0);
	let before = state.store().dynamic("carol").expect("carol").password_hash;
	let app = router(state.clone());
	let request = Request::builder()
		.method("PUT")
		.uri("/api/v1/accounts/carol/password")
		.header(header::AUTHORIZATION, format!("Bearer {}", TOKEN.as_str()))
		.header(header::CONTENT_TYPE, "application/json")
		.body(Body::from(
			json!({ "password": fixtures::second_password() }).to_string(),
		))
		.expect("request");
	let response = app.oneshot(request).await.expect("response");
	assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
	assert_eq!(
		response
			.headers()
			.get(header::RETRY_AFTER)
			.and_then(|value| value.to_str().ok()),
		Some("1")
	);
	assert_eq!(
		state.store().dynamic("carol").expect("carol").password_hash,
		before
	);
}

/// Poll `done` until it holds, for ten seconds at most.
async fn until(done: impl Fn() -> bool) {
	for _ in 0..10_000 {
		if done() {
			return;
		}
		tokio::time::sleep(Duration::from_millis(1)).await;
	}
	panic!("it did not happen");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_given_up_in_line_gives_its_line_place_back() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = test_state(dir.path(), 0).with_password_gate(0, 1);
	let app = router(state.clone());
	let waiting = tokio::spawn({
		let app = app.clone();
		async move { app.oneshot(create_request("carol")).await }
	});
	until(|| state.password_line_waiting() == 1).await;

	waiting.abort();
	let _ = waiting.await;
	assert_eq!(
		state.password_line_waiting(),
		0,
		"the line place is given back"
	);

	// The place given back is there for the next write: it waits in line rather
	// than being refused at once.
	let next = tokio::time::timeout(
		Duration::from_millis(50),
		app.clone().oneshot(create_request("dave")),
	)
	.await;
	assert!(
		next.is_err(),
		"the next write was refused instead of waiting"
	);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_derivation_whose_client_is_gone_keeps_its_place_until_it_ends() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = test_state(dir.path(), 0).with_password_gate(1, 0);
	let derivation = tokio::spawn({
		let state = state.clone();
		async move {
			state
				.derive_password(Secret::new(fixtures::password().to_string()), false)
				.await
		}
	});
	until(|| state.password_places_free() == 0).await;

	// The client goes away while the hash runs.
	derivation.abort();
	let _ = derivation.await;
	assert_eq!(
		state.password_places_free(),
		0,
		"the place is given back when the derivation ends, not when the client goes"
	);
	until(|| state.password_places_free() == 1).await;
	assert!(
		state
			.derive_password(Secret::new(fixtures::password().to_string()), false)
			.await
			.is_ok(),
		"the next write is not refused"
	);
}
