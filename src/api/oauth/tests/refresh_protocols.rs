//! The account's protocol allowlist and the refresh tokens it governs: a
//! family ends once the account is closed to the API protocol, and keeps
//! refreshing while the account still lists it.

use axum::http::StatusCode;

use super::base::{keys, state_with_lifetimes};
use super::refresh::{MONTH, refresh, sign_in};
use crate::api::{ApiState, router};

/// [`refreshing_app`] with the live directory attached, so an account's
/// protocol allowlist is read at each refresh.
fn refreshing_app_with_directory(dir: &std::path::Path) -> (axum::Router, ApiState) {
	let state = state_with_lifetimes(dir, &keys(), 900, Some(MONTH));
	let handle = state.store().handle();
	let state = state.with_directory(handle);
	(router(state.clone()), state)
}

#[tokio::test]
async fn a_family_ends_when_the_account_is_closed_to_the_api_protocol() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, state) = refreshing_app_with_directory(dir.path());
	let body = sign_in(&app, "bob@example.org", "read").await;
	let token = body["refresh_token"].as_str().expect("refresh").to_string();
	state
		.store()
		.set_allowed_protocols("bob", Some(vec![crate::config::Protocol::Imap]))
		.expect("close");
	let (status, body) = refresh(&app, &token).await;
	assert_eq!(
		(status, body["error"].as_str()),
		(StatusCode::BAD_REQUEST, Some("invalid_grant"))
	);
}

#[tokio::test]
async fn an_account_that_still_lists_api_keeps_refreshing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, state) = refreshing_app_with_directory(dir.path());
	let body = sign_in(&app, "bob@example.org", "read").await;
	let token = body["refresh_token"].as_str().expect("refresh").to_string();
	state
		.store()
		.set_allowed_protocols("bob", Some(vec![crate::config::Protocol::Api]))
		.expect("keep");
	let (status, _) = refresh(&app, &token).await;
	assert_eq!(status, StatusCode::OK);
}
