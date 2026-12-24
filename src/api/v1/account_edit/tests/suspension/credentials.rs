//! The password, the display name and the second factor of a suspended
//! account, over HTTP: a key confined to domains is refused them, an unconfined
//! key is not, and an account that is not suspended is open to the confined key
//! as before.

use axum::http::StatusCode;
use serde_json::{Value, json};

use super::fixture::*;

const NEW_PASSWORD: &str = "another long enough password 2";
const CHANGING: &str = "changing the password or display name of a suspended account";

fn says_changing(body: &Value) -> bool {
	body.to_string().contains(CHANGING)
}

#[tokio::test]
async fn a_confined_key_does_not_set_the_password_of_a_suspended_account() {
	let world = world();
	world.store.set_disabled("alice", true).expect("suspend");
	let before = world.store.dynamic("alice").expect("alice").password_hash;
	let (status, body) = call(
		&world.state,
		"PUT",
		"/api/v1/accounts/alice/password",
		OF_A,
		Some(json!({"password": NEW_PASSWORD})),
	)
	.await;
	assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
	assert!(says_changing(&body), "{body}");
	let after = world.store.dynamic("alice").expect("alice").password_hash;
	assert_eq!(before, after);
}

#[tokio::test]
async fn an_unconfined_key_sets_the_password_of_a_suspended_account() {
	let world = world();
	world.store.set_disabled("alice", true).expect("suspend");
	let before = world.store.dynamic("alice").expect("alice").password_hash;
	let (status, body) = call(
		&world.state,
		"PUT",
		"/api/v1/accounts/alice/password",
		WRITER,
		Some(json!({"password": NEW_PASSWORD})),
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{body}");
	let after = world.store.dynamic("alice").expect("alice").password_hash;
	assert_ne!(before, after);
}

#[tokio::test]
async fn a_confined_key_sets_the_password_of_an_active_account() {
	let world = world();
	let before = world.store.dynamic("alice").expect("alice").password_hash;
	let (status, body) = call(
		&world.state,
		"PUT",
		"/api/v1/accounts/alice/password",
		OF_A,
		Some(json!({"password": NEW_PASSWORD})),
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{body}");
	let after = world.store.dynamic("alice").expect("alice").password_hash;
	assert_ne!(before, after);
}

#[tokio::test]
async fn a_confined_key_does_not_set_the_display_name_of_a_suspended_account() {
	let world = world();
	world.store.set_disabled("alice", true).expect("suspend");
	let (status, body) = call(
		&world.state,
		"PUT",
		"/api/v1/accounts/alice/display_name",
		OF_A,
		Some(json!({"display_name": "Alice"})),
	)
	.await;
	assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
	assert!(says_changing(&body), "{body}");
	assert_eq!(world.store.display_name("alice"), None);
}

#[tokio::test]
async fn an_unconfined_key_sets_the_display_name_of_a_suspended_account() {
	let world = world();
	world.store.set_disabled("alice", true).expect("suspend");
	let (status, body) = call(
		&world.state,
		"PUT",
		"/api/v1/accounts/alice/display_name",
		WRITER,
		Some(json!({"display_name": "Alice"})),
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(world.store.display_name("alice").as_deref(), Some("Alice"));
}

#[tokio::test]
async fn a_confined_key_does_not_enrol_totp_on_a_suspended_account() {
	let world = world();
	world.store.set_disabled("alice", true).expect("suspend");
	let before = world.store.dynamic("alice").expect("alice").totp_secret;
	let (status, body) = call(
		&world.state,
		"POST",
		"/api/v1/accounts/alice/totp",
		OF_A,
		None,
	)
	.await;
	assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
	assert!(body.to_string().contains(CHANGING), "{body}");
	let after = world.store.dynamic("alice").expect("alice").totp_secret;
	assert_eq!(before, after);
}

#[tokio::test]
async fn a_confined_key_does_not_remove_totp_of_a_suspended_account() {
	let world = world();
	let (status, body) = call(
		&world.state,
		"POST",
		"/api/v1/accounts/alice/totp",
		WRITER,
		None,
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{body}");
	world.store.set_disabled("alice", true).expect("suspend");
	let before = world.store.dynamic("alice").expect("alice").totp_secret;
	assert!(before.is_some());
	let (status, body) = call(
		&world.state,
		"DELETE",
		"/api/v1/accounts/alice/totp",
		OF_A,
		None,
	)
	.await;
	assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
	assert!(body.to_string().contains(CHANGING), "{body}");
	let after = world.store.dynamic("alice").expect("alice").totp_secret;
	assert_eq!(before, after);
}

#[tokio::test]
async fn an_unconfined_key_changes_totp_of_a_suspended_account() {
	let world = world();
	world.store.set_disabled("alice", true).expect("suspend");
	let (status, body) = call(
		&world.state,
		"POST",
		"/api/v1/accounts/alice/totp",
		WRITER,
		None,
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert!(
		world
			.store
			.dynamic("alice")
			.expect("alice")
			.totp_secret
			.is_some()
	);
	let (status, body) = call(
		&world.state,
		"DELETE",
		"/api/v1/accounts/alice/totp",
		WRITER,
		None,
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert!(
		world
			.store
			.dynamic("alice")
			.expect("alice")
			.totp_secret
			.is_none()
	);
}

#[tokio::test]
async fn a_confined_key_changes_totp_of_an_active_account() {
	let world = world();
	let (status, body) = call(
		&world.state,
		"POST",
		"/api/v1/accounts/alice/totp",
		OF_A,
		None,
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{body}");
	let (status, body) = call(
		&world.state,
		"DELETE",
		"/api/v1/accounts/alice/totp",
		OF_A,
		None,
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{body}");
}
