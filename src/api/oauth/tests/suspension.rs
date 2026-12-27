//! A suspension of the account that is lifted before the next check still ends
//! the OAuth grants it had: the refresh tokens and the access tokens.

use axum::http::StatusCode;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use super::base::{keys, state_with_lifetimes};
use super::refresh::{now, refresh, refreshing_app, sign_in};
use crate::api::ApiState;
use crate::api::tests::jmap_ws::revoke::serve;
use crate::test_support::sessions as live;

/// A token for `bob` carrying the credential mark the grants give it.
fn access_token(state: &ApiState) -> String {
	let authz = state.authz().expect("authz");
	let scopes = super::scopes::Scopes::parse("read").expect("scope");
	let mark = state
		.directory_snapshot()
		.and_then(|directory| directory.credential_mark("bob"));
	assert!(mark.is_some(), "bob has a credential mark");
	authz
		.issue_token(
			"bob",
			state.store().account_id("bob"),
			&scopes,
			&authz.random_code().expect("jti"),
			now(),
			mark,
		)
		.expect("token")
}

fn bob(dir: &std::path::Path) -> ApiState {
	let state = state_with_lifetimes(dir, &keys(), 3600, None);
	let directory = state.store().handle();
	state
		.with_directory(directory)
		.with_event_poll(live::TICK)
		.with_credential_tick(live::TICK)
}

#[tokio::test]
async fn a_suspension_lifted_before_a_check_ends_the_refresh_family() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, state) = refreshing_app(dir.path());
	let body = sign_in(&app, "bob@example.org", "read").await;
	let token = body["refresh_token"].as_str().expect("refresh").to_string();
	state.store().set_disabled("bob", true).expect("suspend");
	state.store().set_disabled("bob", false).expect("enable");
	let (status, body) = refresh(&app, &token).await;
	assert_eq!(
		(status, body["error"].as_str()),
		(StatusCode::BAD_REQUEST, Some("invalid_grant"))
	);
	assert_eq!(super::super::refresh::live_records(dir.path()), 0);
	let fresh = sign_in(&app, "bob@example.org", "read").await;
	assert!(fresh["access_token"].is_string(), "{fresh}");
}

#[tokio::test]
async fn a_suspension_lifted_before_a_check_refuses_an_access_token() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = bob(dir.path());
	let token = access_token(&state);
	state.store().set_disabled("bob", true).expect("suspend");
	state.store().set_disabled("bob", false).expect("enable");
	let mut stream = TcpStream::connect(serve(state.clone()).await)
		.await
		.expect("connect");
	let request = format!(
		"GET /jmap/session HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\n\r\n"
	);
	stream.write_all(request.as_bytes()).await.expect("request");
	let reply = live::read_until(&mut stream, "\r\n\r\n").await;
	assert!(reply.starts_with("HTTP/1.1 401"), "{reply}");
}
