//! The `[api] admins` protection folds both sides, so a list that names `Alice`
//! protects `alice` for a confined key. The panel grant compares the account
//! name verbatim against the entry as written or its lowercase form (see
//! `admin_gates.rs`).

use axum::http::StatusCode;
use serde_json::json;

use super::base::{TOKEN, request_with_body};
use super::fixtures::tenant_key;
use super::isolation_accounts::{admin_world_with, admin_writes, scim_key};
use crate::test_support::fixtures;

fn capitalised() -> Vec<String> {
	vec!["Alice".to_string(), " ROOT ".to_string()]
}

fn new_root() -> serde_json::Value {
	json!({"name": "root", "addresses": ["root@a.test"], "password": fixtures::password()})
}

#[tokio::test]
async fn a_confined_key_does_not_write_an_account_named_in_other_capitals() {
	let (world, app) = admin_world_with(capitalised());
	let before = world.store.dynamic("alice").expect("alice");
	for (method, path, body) in admin_writes("alice") {
		let (status, answer) =
			request_with_body(&app, method, &path, Some(tenant_key()), body).await;
		assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}: {answer}");
	}
	let after = world.store.dynamic("alice").expect("alice stays");
	assert_eq!(after.password_hash, before.password_hash);
	assert_eq!(after.addresses, before.addresses);
	let (status, answer) = request_with_body(
		&app,
		"POST",
		"/api/v1/accounts",
		Some(tenant_key()),
		Some(new_root()),
	)
	.await;
	assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
	assert!(world.store.dynamic("root").is_none());
}

#[tokio::test]
async fn a_confined_scim_key_does_not_patch_an_account_named_in_other_capitals() {
	let (world, app) = admin_world_with(capitalised());
	let before = world.store.dynamic("alice").expect("alice");
	let patch = json!({
		"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
		"Operations": [{"op": "replace", "path": "password", "value": fixtures::password()}],
	});
	let (status, answer) = request_with_body(
		&app,
		"PATCH",
		"/scim/v2/Users/alice",
		Some(scim_key()),
		Some(patch),
	)
	.await;
	assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
	let after = world.store.dynamic("alice").expect("alice stays");
	assert_eq!(after.password_hash, before.password_hash);
}

#[tokio::test]
async fn an_unrestricted_key_writes_an_account_named_in_other_capitals() {
	let (world, app) = admin_world_with(capitalised());
	let before = world.store.dynamic("alice").expect("alice");
	let (status, answer) = request_with_body(
		&app,
		"PUT",
		"/api/v1/accounts/alice/password",
		Some(TOKEN.as_str()),
		Some(json!({"password": fixtures::password()})),
	)
	.await;
	assert!(status.is_success(), "{status} {answer}");
	let after = world.store.dynamic("alice").expect("alice");
	assert_ne!(after.password_hash, before.password_hash);
	let (status, answer) = request_with_body(
		&app,
		"POST",
		"/api/v1/accounts",
		Some(TOKEN.as_str()),
		Some(new_root()),
	)
	.await;
	assert!(status.is_success(), "{status} {answer}");
}

#[tokio::test]
async fn the_panel_grant_follows_the_name_in_other_capitals() {
	let (_world, app) = admin_world_with(capitalised());
	let (status, body) = request_with_body(
		&app,
		"PUT",
		"/api/v1/accounts/alice/password",
		Some(TOKEN.as_str()),
		Some(json!({"password": fixtures::password()})),
	)
	.await;
	assert!(status.is_success(), "{status} {body}");
	let (status, body) = request_with_body(
		&app,
		"POST",
		"/api/v1/auth/verify",
		Some(TOKEN.as_str()),
		Some(json!({"name": "alice", "password": fixtures::password()})),
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(body["valid"], true, "{body}");
	assert_eq!(body["admin"], true, "{body}");
}

/// Every write a confined key sends about `alice`, with the answer it gets:
/// the api routes, the suspension and the SCIM display-name change.
async fn refusals_for_alice(app: &axum::Router) -> Vec<(String, StatusCode, serde_json::Value)> {
	let mut answers = Vec::new();
	let mut writes = admin_writes("alice");
	writes.push(("POST", "/api/v1/accounts/alice/disable".to_string(), None));
	for (method, path, body) in writes {
		let (status, answer) =
			request_with_body(app, method, &path, Some(tenant_key()), body).await;
		answers.push((format!("{method} {path}"), status, answer));
	}
	let rename = json!({
		"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
		"Operations": [{"op": "replace", "path": "displayName", "value": "Renamed"}],
	});
	let (status, answer) = request_with_body(
		app,
		"PATCH",
		"/scim/v2/Users/alice",
		Some(scim_key()),
		Some(rename),
	)
	.await;
	answers.push(("PATCH /scim/v2/Users/alice".to_string(), status, answer));
	answers
}

#[tokio::test]
async fn a_capitalised_entry_refuses_a_confined_key_like_the_lowercase_one() {
	let (_capital, capital_app) = admin_world_with(capitalised());
	let (_lower, lower_app) = admin_world_with(vec!["alice".to_string(), "root".to_string()]);
	let capital = refusals_for_alice(&capital_app).await;
	let lower = refusals_for_alice(&lower_app).await;
	assert_eq!(capital.len(), lower.len());
	for ((path, status, answer), (_, lower_status, lower_answer)) in capital.iter().zip(&lower) {
		assert_eq!(*status, StatusCode::FORBIDDEN, "{path}: {answer}");
		assert_eq!(status, lower_status, "{path}");
		assert_eq!(answer, lower_answer, "{path}");
	}
}

#[tokio::test]
async fn the_same_administrator_twice_in_two_capitals_is_protected_once() {
	let (world, app) = admin_world_with(vec!["Alice".to_string(), "alice".to_string()]);
	let before = world.store.dynamic("alice").expect("alice").password_hash;
	let (status, answer) = request_with_body(
		&app,
		"PUT",
		"/api/v1/accounts/alice/password",
		Some(tenant_key()),
		Some(json!({"password": fixtures::password()})),
	)
	.await;
	assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
	let after = world
		.store
		.dynamic("alice")
		.expect("alice stays")
		.password_hash;
	assert_eq!(after, before);
}

/// An entry that is not an account name (an address, here) matches no local
/// account: the loader warns about it at start, and it protects nobody.
#[tokio::test]
async fn an_entry_that_is_not_an_account_name_protects_no_local_account() {
	let (world, app) = admin_world_with(vec!["Ops@Example.org".to_string()]);
	let before = world.store.dynamic("alice").expect("alice").password_hash;
	let (status, answer) = request_with_body(
		&app,
		"PUT",
		"/api/v1/accounts/alice/password",
		Some(tenant_key()),
		Some(json!({"password": fixtures::password()})),
	)
	.await;
	assert!(status.is_success(), "{status} {answer}");
	let after = world.store.dynamic("alice").expect("alice").password_hash;
	assert_ne!(after, before);
}
