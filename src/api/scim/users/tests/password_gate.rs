//! A SCIM user whose password gets no place in the derivation gate is refused
//! with `429` and `Retry-After` and is not created; with a place it is created.

use axum::http::StatusCode;
use serde_json::{Value, json};

use crate::api::scim::tests::base::{SCIM_KEY_SECRET, app, build_state, send_with_headers};

fn create_alice() -> Value {
	json!({
		"userName": "alice",
		"active": true,
		"emails": [{"value": "alice@example.org"}],
		"password": "Correct-Horse-Battery-9"
	})
}

#[tokio::test]
async fn a_user_with_a_password_and_no_place_is_refused_with_retry_after() {
	let (_dir, state) = build_state();
	let state = state.with_password_gate(0, 0);
	let (status, body, headers) = send_with_headers(
		&app(state.clone()),
		"POST",
		"/scim/v2/Users",
		Some(SCIM_KEY_SECRET.as_str()),
		Some(&create_alice()),
	)
	.await;
	assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
	assert_eq!(
		headers
			.get(axum::http::header::RETRY_AFTER)
			.and_then(|value| value.to_str().ok()),
		Some("1")
	);
	assert!(
		!state
			.accounts()
			.iter()
			.any(|account| account.name == "alice")
	);
}

#[tokio::test]
async fn a_user_with_a_password_and_a_place_is_created_as_before() {
	let (_dir, state) = build_state();
	let state = state.with_password_gate(1, 1);
	let (status, body, _) = send_with_headers(
		&app(state.clone()),
		"POST",
		"/scim/v2/Users",
		Some(SCIM_KEY_SECRET.as_str()),
		Some(&create_alice()),
	)
	.await;
	assert_eq!(status, StatusCode::CREATED, "{body}");
}

/// A user created without a password, for the writes below to change.
fn create_without_password() -> Value {
	json!({
		"userName": "alice",
		"active": true,
		"emails": [{"value": "alice@example.org"}],
	})
}

/// A gate with no place, with `alice` made before it is closed to passwords:
/// a creation with no password takes no place.
async fn state_with_alice_and_no_place() -> (tempfile::TempDir, crate::api::state::ApiState) {
	let (dir, state) = build_state();
	let state = state.with_password_gate(0, 0);
	let (status, body, _) = send_with_headers(
		&app(state.clone()),
		"POST",
		"/scim/v2/Users",
		Some(SCIM_KEY_SECRET.as_str()),
		Some(&create_without_password()),
	)
	.await;
	assert_eq!(status, StatusCode::CREATED, "{body}");
	(dir, state)
}

#[tokio::test]
async fn a_put_with_a_password_and_no_place_is_refused_and_keeps_the_password() {
	let (_dir, state) = state_with_alice_and_no_place().await;
	let before = state.store().dynamic("alice").expect("alice").password_hash;
	let put = json!({
		"userName": "alice",
		"active": true,
		"emails": [{"value": "alice@example.org"}],
		"password": "Correct-Horse-Battery-9"
	});
	let (status, body, headers) = send_with_headers(
		&app(state.clone()),
		"PUT",
		"/scim/v2/Users/alice",
		Some(SCIM_KEY_SECRET.as_str()),
		Some(&put),
	)
	.await;
	assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
	assert_eq!(
		headers
			.get(axum::http::header::RETRY_AFTER)
			.and_then(|value| value.to_str().ok()),
		Some("1")
	);
	assert_eq!(
		state.store().dynamic("alice").expect("alice").password_hash,
		before
	);
}

#[tokio::test]
async fn a_patch_with_a_password_and_no_place_leaves_the_account_untouched() {
	let (_dir, state) = state_with_alice_and_no_place().await;
	let before = state.store().dynamic("alice").expect("alice");
	let patch = json!({
		"Operations": [
			{"op": "replace", "path": "password", "value": "Correct-Horse-Battery-9"},
			{"op": "replace", "path": "active", "value": false}
		]
	});
	let (status, body, headers) = send_with_headers(
		&app(state.clone()),
		"PATCH",
		"/scim/v2/Users/alice",
		Some(SCIM_KEY_SECRET.as_str()),
		Some(&patch),
	)
	.await;
	assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
	assert!(headers.get(axum::http::header::RETRY_AFTER).is_some());
	let after = state.store().dynamic("alice").expect("alice");
	assert_eq!(after.password_hash, before.password_hash);
	assert_eq!(after.disabled, before.disabled);
}
