//! What a key with the `credentials` scope reaches.

use axum::http::StatusCode;
use serde_json::{Value, json};

use super::fixture::{MAKER, PLAIN, call, token, world};
use crate::api::ApiState;

/// A new key with these scopes, made by `maker`.
async fn made(state: &ApiState, maker: &str, label: &str, scope: &str) -> (StatusCode, Value) {
	let body = json!({ "label": label, "scopes": [scope] });
	let (status, _, answer) = call(state, "POST", "/api/v1/keys", maker, Some(body)).await;
	(status, answer)
}

#[tokio::test]
async fn a_credentials_key_changes_credentials_and_nothing_else() {
	let world = world();
	let state = world.state.clone().with_admins(vec!["boss".to_string()]);
	for name in ["carol", "boss"] {
		let body = json!({
			"name": name,
			"addresses": [format!("{name}@a.example")],
			"password": "amber-harbor-ledger-41",
		});
		let (status, _, answer) =
			call(&state, "POST", "/api/v1/accounts", token(), Some(body)).await;
		assert_eq!(status, StatusCode::OK, "{name}: {answer}");
	}
	let (status, answer) = made(&state, token(), "desk", "credentials").await;
	assert_eq!(status, StatusCode::CREATED, "{answer}");
	assert_eq!(answer["scopes"], json!(["credentials"]));
	let desk = answer["key"].as_str().expect("the key").to_string();
	let (status, _, _) = call(&state, "POST", "/api/v1/accounts/carol/totp", token(), None).await;
	assert_eq!(status, StatusCode::OK);
	let password = || Some(json!({ "password": "copper-meadow-signal-93" }));
	for (method, action, body) in [("PUT", "password", password()), ("DELETE", "totp", None)] {
		let own = format!("/api/v1/accounts/carol/{action}");
		let (status, _, answer) = call(&state, method, &own, &desk, body.clone()).await;
		assert_eq!(status, StatusCode::OK, "{method} {own}: {answer}");
		let admin = format!("/api/v1/accounts/boss/{action}");
		let (status, _, _) = call(&state, method, &admin, &desk, body.clone()).await;
		assert_eq!(status, StatusCode::FORBIDDEN, "{method} {admin}");
		// Reading does not carry it.
		let (status, _, _) = call(&state, method, &own, PLAIN, body).await;
		assert_eq!(status, StatusCode::FORBIDDEN, "{method} {own}");
	}
	for (method, path) in [
		("GET", "/api/v1/accounts"),
		("POST", "/api/v1/accounts/carol/totp"),
		("DELETE", "/api/v1/accounts/carol"),
		("GET", "/api/v1/keys"),
	] {
		let (status, _, _) = call(&state, method, path, &desk, None).await;
		assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}");
	}
}

/// `key`, `read` and `write` do not name `credentials`, so their holder does
/// not hand it on.
#[tokio::test]
async fn a_key_without_the_scope_does_not_make_a_credentials_key() {
	let world = world();
	let (status, answer) = made(&world.state, MAKER, "desk", "credentials").await;
	assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
}
