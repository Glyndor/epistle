//! A code or a device grant is bound to the `client_id` that asked for it, and
//! only a token request that names exactly the same one redeems it.

use axum::http::StatusCode;

use super::credential_change::refused;
use super::refresh::{CHALLENGE, VERIFIER, post, refreshing_app};
use crate::api::ApiState;
use crate::test_support::fixtures;

const BOB: &str = "bob@example.org";
const DEVICE: &str = "grant_type=urn:ietf:params:oauth:grant-type:device_code";

/// Every way of naming something that is not the client `cli`.
fn others() -> Vec<String> {
	let mut others: Vec<String> = [
		"client_id=CLI",
		"client_id=cl",
		"client_id=cli2",
		"client_id=cli%20",
		// The first letter is the Cyrillic es.
		"client_id=%D1%81li",
		"client_id=",
		"client_id=cli%00",
	]
	.map(String::from)
	.to_vec();
	others.push(format!("client_id={}", "c".repeat(257)));
	// No `client_id` at all.
	others.push("unrelated=1".to_string());
	others
}

fn password() -> String {
	fixtures::password().replace(' ', "%20")
}

async fn authorize(app: &axum::Router, client: &str) -> (StatusCode, serde_json::Value) {
	let form = format!(
		"client_id={client}&code_challenge={CHALLENGE}&code_challenge_method=S256&login={BOB}\
		 &password={}&scope=read",
		password()
	);
	post(app, "/oauth/authorize", &form).await
}

async fn code_of(app: &axum::Router, client: &str) -> String {
	let (status, body) = authorize(app, client).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	body["code"].as_str().expect("code").to_string()
}

async fn redeem(app: &axum::Router, code: &str, client: &str) -> (StatusCode, serde_json::Value) {
	let form =
		format!("{client}&grant_type=authorization_code&code={code}&code_verifier={VERIFIER}");
	post(app, "/oauth/token", &form).await
}

/// An approved device grant of `client`, by its `device_code`.
async fn approved_device(app: &axum::Router, client: &str) -> String {
	let form = format!("client_id={client}");
	let (status, grant) = post(app, "/oauth/device_authorization", &form).await;
	assert_eq!(status, StatusCode::OK, "{grant}");
	let approve = format!(
		"user_code={}&login={BOB}&password={}",
		grant["user_code"].as_str().expect("user_code"),
		password()
	);
	let (status, body) = post(app, "/oauth/device/approve", &approve).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	grant["device_code"]
		.as_str()
		.expect("device_code")
		.to_string()
}

async fn poll(app: &axum::Router, code: &str, client: &str) -> (StatusCode, serde_json::Value) {
	let form = format!("{client}&{DEVICE}&device_code={code}");
	post(app, "/oauth/token", &form).await
}

/// Both entrances answer `invalid_request` to `client`.
async fn assert_not_granted(app: &axum::Router, client: &str) {
	let (status, body) = authorize(app, client).await;
	assert_eq!(status, StatusCode::BAD_REQUEST, "{client:?} {body}");
	assert_eq!(body["error"], "invalid_request", "{client:?}");
	let form = format!("client_id={client}");
	let (status, body) = post(app, "/oauth/device_authorization", &form).await;
	assert_eq!(status, StatusCode::BAD_REQUEST, "{client:?} {body}");
	assert_eq!(body["error"], "invalid_request", "{client:?}");
}

#[tokio::test]
async fn a_code_is_redeemed_only_with_the_exact_client_id() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, _state) = refreshing_app(dir.path());
	for other in others() {
		let code = code_of(&app, "cli").await;
		let (status, body) = redeem(&app, &code, &other).await;
		assert!(refused(status, &body), "{other} {status} {body}");
	}
	let code = code_of(&app, "cli").await;
	let (status, body) = redeem(&app, &code, "client_id=cli").await;
	assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn a_device_grant_is_redeemed_only_with_the_exact_client_id() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, _state) = refreshing_app(dir.path());
	let code = approved_device(&app, "cli").await;
	for other in others() {
		let (status, body) = poll(&app, &code, &other).await;
		assert!(refused(status, &body), "{other} {status} {body}");
	}
	// None of those polls consumed the grant or moved its polling clock.
	let (status, body) = poll(&app, &code, "client_id=cli").await;
	assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn a_client_id_of_256_bytes_is_bound_and_one_of_257_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, _state) = refreshing_app(dir.path());
	let longest = "c".repeat(256);
	let named = format!("client_id={longest}");
	let code = code_of(&app, &longest).await;
	let (status, body) = redeem(&app, &code, &named).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	let code = approved_device(&app, &longest).await;
	let (status, body) = poll(&app, &code, &named).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_not_granted(&app, &"c".repeat(257)).await;
}

#[tokio::test]
async fn an_empty_client_id_or_one_with_control_characters_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, _state) = refreshing_app(dir.path());
	for client in [
		"",
		"%00",
		"cli%0A",
		"cli%0D",
		"c%09li",
		"cli%7F",
		"cli%C2%85",
	] {
		assert_not_granted(&app, client).await;
	}
}

/// Take the client away from a grant: both entrances ask for one, so such a
/// grant is made in the store.
fn unbind_code(state: &ApiState, code: &str) {
	let authz = state.authz().expect("authz");
	let mut codes = authz.codes.lock().expect("codes");
	codes.get_mut(code).expect("code").client_id = None;
}

#[tokio::test]
async fn a_grant_without_a_client_is_redeemed_only_without_client_id() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, state) = refreshing_app(dir.path());

	let code = code_of(&app, "cli").await;
	unbind_code(&state, &code);
	let (status, body) = redeem(&app, &code, "client_id=cli").await;
	assert!(refused(status, &body), "{status} {body}");
	let code = code_of(&app, "cli").await;
	unbind_code(&state, &code);
	let (status, body) = redeem(&app, &code, "unrelated=1").await;
	assert_eq!(status, StatusCode::OK, "{body}");

	let device = approved_device(&app, "cli").await;
	{
		let authz = state.authz().expect("authz");
		let mut devices = authz.devices.lock().expect("devices");
		devices.get_mut(&device).expect("device").client_id = None;
	}
	let (status, body) = poll(&app, &device, "client_id=cli").await;
	assert!(refused(status, &body), "{status} {body}");
	let (status, body) = poll(&app, &device, "unrelated=1").await;
	assert_eq!(status, StatusCode::OK, "{body}");
}
