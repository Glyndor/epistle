//! What a key with the `credentials` scope is refused, and leaves as it was.

use axum::http::StatusCode;
use serde_json::{Value, json};

use super::fixture::{World, call, token, world};
use crate::api::{ApiKeyStore, ApiState};
use crate::storage::lock::{FileLock, reached};
use crate::storage::locked::lock_path;

const LIMIT: std::time::Duration = std::time::Duration::from_secs(60);

/// Create the dynamic account `name` in `domain`.
async fn account(state: &ApiState, name: &str, domain: &str) {
	let body = json!({
		"name": name,
		"addresses": [format!("{name}@{domain}")],
		"password": "amber-harbor-ledger-41",
	});
	let (status, _, answer) = call(state, "POST", "/api/v1/accounts", token(), Some(body)).await;
	assert_eq!(status, StatusCode::OK, "{name}: {answer}");
}

/// The secret of a new key `desk` holding `credentials` in `domains`.
async fn desk(state: &ApiState, domains: &[&str]) -> String {
	let body = json!({ "label": "desk", "scopes": ["credentials"], "domains": domains });
	let (status, _, answer) = call(state, "POST", "/api/v1/keys", token(), Some(body)).await;
	assert_eq!(status, StatusCode::CREATED, "{answer}");
	answer["key"].as_str().expect("the key").to_string()
}

fn password() -> Option<Value> {
	Some(json!({ "password": "copper-meadow-signal-93" }))
}

fn stored_hash(world: &World, name: &str) -> String {
	let account = world.state.store().dynamic_account(name);
	account.expect("the account").password_hash
}

#[tokio::test]
async fn an_administrator_written_percent_encoded_is_refused_like_the_plain_name() {
	let world = world();
	let state = world.state.clone().with_admins(vec!["boss".to_string()]);
	account(&state, "boss", "a.example").await;
	let desk = desk(&state, &[]).await;
	let before = stored_hash(&world, "boss");
	for (method, action, body) in [("PUT", "password", password()), ("DELETE", "totp", None)] {
		let plain = format!("/api/v1/accounts/boss/{action}");
		let (status, _, refusal) = call(&state, method, &plain, &desk, body.clone()).await;
		assert_eq!(status, StatusCode::FORBIDDEN, "{method} {plain}: {refusal}");
		let encoded = format!("/api/v1/accounts/%62oss/{action}");
		let (status, _, answer) = call(&state, method, &encoded, &desk, body).await;
		assert_eq!(
			status,
			StatusCode::FORBIDDEN,
			"{method} {encoded}: {answer}"
		);
		assert_eq!(answer, refusal, "{method} {encoded}");
	}
	assert_eq!(stored_hash(&world, "boss"), before);
}

#[tokio::test]
async fn an_account_outside_the_domains_answers_like_a_missing_one() {
	let world = world();
	account(&world.state, "dora", "b.example").await;
	let desk = desk(&world.state, &["a.example"]).await;
	let before = stored_hash(&world, "dora");
	for (method, action, body) in [("PUT", "password", password()), ("DELETE", "totp", None)] {
		let other = format!("/api/v1/accounts/dora/{action}");
		let (status, _, outside) = call(&world.state, method, &other, &desk, body.clone()).await;
		assert_eq!(status, StatusCode::NOT_FOUND, "{method} {other}: {outside}");
		let missing = format!("/api/v1/accounts/nobody/{action}");
		let (status, _, answer) = call(&world.state, method, &missing, &desk, body).await;
		assert_eq!(
			status,
			StatusCode::NOT_FOUND,
			"{method} {missing}: {answer}"
		);
		assert_eq!(answer, outside, "{method} {missing}");
	}
	assert_eq!(stored_hash(&world, "dora"), before);
}

#[tokio::test]
async fn only_the_two_credential_changes_are_admitted() {
	let world = world();
	account(&world.state, "carol", "a.example").await;
	let desk = desk(&world.state, &[]).await;
	let before = stored_hash(&world, "carol");
	for (method, path) in [
		("PUT", "/api/v1/accounts/carol/password/"),
		("DELETE", "/api/v1/accounts/carol/totp/"),
		("PUT", "/api/v1/accounts//password"),
		("DELETE", "/api/v1/accounts//totp"),
		("POST", "/api/v1/accounts/carol/password"),
		("PUT", "/api/v1/accounts/carol/totp"),
	] {
		let (status, _, answer) = call(&world.state, method, path, &desk, password()).await;
		assert!(
			matches!(
				status,
				StatusCode::FORBIDDEN | StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
			),
			"{method} {path}: {status} {answer}"
		);
	}
	assert_eq!(stored_hash(&world, "carol"), before);
}

/// A key that names no scopes holds `key`, so only the scope it lacks keeps it
/// from making a `credentials` key.
#[tokio::test]
async fn a_key_that_names_no_scopes_does_not_hold_credentials() {
	let world = world();
	let data_dir = world.state.data_dir();
	// Written to the file by hand: the store does not add a key without scopes.
	let file = data_dir.join("api_keys.toml");
	let mut text = std::fs::read_to_string(&file).expect("key file");
	let hash = crate::api::api_keys::sha256_hash("old-secret");
	text.push_str(&format!("\n[[keys]]\nlabel = \"old\"\nhash = \"{hash}\"\n"));
	std::fs::write(&file, text).expect("write");
	world.state.api_keys().reload_file(&file).expect("reload");
	let (status, _, answer) = call(&world.state, "GET", "/api/v1/keys", "old-secret", None).await;
	assert_eq!(status, StatusCode::OK, "{answer}");
	let body = json!({ "label": "desk", "scopes": ["credentials"] });
	let (status, _, answer) = call(
		&world.state,
		"POST",
		"/api/v1/keys",
		"old-secret",
		Some(body),
	)
	.await;
	assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_scope_withdrawn_while_the_request_waits_leaves_the_password() {
	let world = world();
	account(&world.state, "carol", "a.example").await;
	let desk = desk(&world.state, &[]).await;
	let before = stored_hash(&world, "carol");
	let data_dir = world.state.data_dir();
	let accounts = lock_path(&data_dir.join("accounts.toml"));
	let held = FileLock::acquire(&accounts).expect("lock");
	let waiting = reached::watch(&accounts);
	let state = world.state.clone();
	let request = tokio::spawn(async move {
		let path = "/api/v1/accounts/carol/password";
		call(&state, "PUT", path, &desk, password()).await
	});
	tokio::time::timeout(LIMIT, waiting.acquire())
		.await
		.expect("the write asks for the lock")
		.expect("open")
		.forget();
	ApiKeyStore::open(data_dir)
		.expect("key store")
		.set_scopes("desk", &["read".to_string()])
		.expect("withdraw");
	world
		.state
		.api_keys()
		.reload_file(&data_dir.join("api_keys.toml"))
		.expect("reload");
	drop(held);
	let (status, _, answer) = tokio::time::timeout(LIMIT, request)
		.await
		.expect("answered")
		.expect("joined");
	assert_eq!(status, StatusCode::NOT_FOUND, "{answer}");
	assert_eq!(stored_hash(&world, "carol"), before);
}
