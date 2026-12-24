//! The answer to a SCIM write is read as the caller holds it at the answer. An
//! account another administrator moved out of the caller's domains after the
//! write is answered as one that does not exist, and a normal write is answered
//! as before.

use axum::http::StatusCode;
use serde_json::json;

use super::base::app;
use super::tenants::{call, tenant_key, tenants, unconfined_key};
use crate::api::api_keys::{ApiKeyStore, Scope};
use crate::api::scim::users::answer_in_scope;
use crate::api::state::MatchedAuth;
use crate::directory_store::{DynamicAccount, WireTarget};

const USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";

fn tenant_auth() -> MatchedAuth {
	MatchedAuth {
		token: Some(tenant_key().to_string()),
		client_ip: None,
		configured: false,
		acceptable_scopes: vec![Scope::Scim],
		account_scoped: false,
	}
}

#[tokio::test]
async fn a_normal_create_is_answered_with_the_account() {
	let (_dir, state, _store) = tenants();
	let app = app(state);
	let body = json!({
		"schemas": [USER_SCHEMA],
		"userName": "erin",
		"active": true,
		"emails": [{"value": "erin@a.test"}],
	});
	let (status, answer) = call(&app, "POST", "/scim/v2/Users", tenant_key(), Some(&body)).await;
	assert_eq!(status, StatusCode::CREATED);
	assert_eq!(answer["userName"], "erin");
	assert_eq!(answer["emails"][0]["value"], "erin@a.test");
}

#[tokio::test]
async fn a_normal_replace_is_answered_with_the_account() {
	let (_dir, state, _store) = tenants();
	let app = app(state);
	let body = json!({
		"schemas": [USER_SCHEMA],
		"userName": "alice",
		"active": true,
		"displayName": "Alice Example",
		"emails": [{"value": "alice@a.test"}],
	});
	let (status, answer) = call(
		&app,
		"PUT",
		"/scim/v2/Users/alice",
		tenant_key(),
		Some(&body),
	)
	.await;
	assert_eq!(status, StatusCode::OK);
	assert_eq!(answer["userName"], "alice");
	assert_eq!(answer["displayName"], "Alice Example");
}

#[test]
fn an_account_inside_the_callers_domains_is_answered() {
	let (_dir, state, _store) = tenants();
	let answer = answer_in_scope(
		&state,
		&tenant_auth(),
		&WireTarget::Name("alice".to_string()),
	);
	let Ok(account) = answer else {
		panic!("alice is inside the tenant's domains");
	};
	assert_eq!(account.name, "alice");
}

#[test]
fn an_account_moved_out_of_the_callers_domains_is_answered_as_missing() {
	let (_dir, state, store) = tenants();
	// alice holds a.test, inside the tenant. Another administrator moves her to
	// b.test after the write, and the response is read only afterwards.
	store
		.replace_account_if("alice", None, |current| {
			Some(DynamicAccount {
				addresses: vec!["alice@b.test".to_string()],
				display_name: Some("Moved Name".to_string()),
				..current.clone()
			})
		})
		.expect("alice is moved");
	let answer = answer_in_scope(
		&state,
		&tenant_auth(),
		&WireTarget::Name("alice".to_string()),
	);
	let Err(error) = answer else {
		panic!("the account left the caller's reach: its answer must be refused");
	};
	assert_eq!(error.status, StatusCode::NOT_FOUND);
	let text = format!("{error:?}");
	assert!(
		!text.contains("alice@b.test") && !text.contains("Moved Name"),
		"{text}"
	);
}

#[test]
fn a_write_answered_after_the_scope_is_withdrawn_is_a_missing_user_and_is_kept() {
	let (dir, state, store) = tenants();
	// The write lands while the key still holds the SCIM scope.
	store
		.replace_account_if("alice", None, |current| {
			Some(DynamicAccount {
				display_name: Some("Kept Name".to_string()),
				..current.clone()
			})
		})
		.expect("the write lands");
	// The scope is withdrawn from the key before the answer is read.
	let mut keys = ApiKeyStore::open(dir.path()).expect("key store");
	keys.set_scopes("tenant-a", &["manage:read".to_string()])
		.expect("scope withdrawn");
	let text = std::fs::read_to_string(dir.path().join("api_keys.toml")).expect("key file");
	state.api_keys().reload_from(&text).expect("keys reloaded");
	let answer = answer_in_scope(
		&state,
		&tenant_auth(),
		&WireTarget::Name("alice".to_string()),
	);
	let Err(error) = answer else {
		panic!("the key no longer holds the scope: the answer must be refused");
	};
	assert_eq!(error.status, StatusCode::NOT_FOUND);
	let text = format!("{error:?}");
	assert!(text.contains("no such user"), "{text}");
	assert_eq!(
		state
			.store()
			.dynamic("alice")
			.and_then(|account| account.display_name)
			.as_deref(),
		Some("Kept Name"),
		"the write itself is kept"
	);
}

/// An administrator of another tenant is not found by a key confined to `a.test`:
/// the write is answered `404 no such user`, never the administrator refusal, so
/// the tenant learns nothing about an account in `b.test`.
#[tokio::test]
async fn a_confined_key_meets_another_tenants_administrator_as_no_such_user() {
	let (_dir, state, _store) = tenants();
	let app = app(state.with_admins(vec!["carol".to_string()]));
	let put = json!({
		"schemas": [USER_SCHEMA],
		"userName": "carol",
		"active": false,
		"emails": [{"value": "carol@b.test"}],
	});
	let patch = json!({
		"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
		"Operations": [{"op": "replace", "path": "displayName", "value": "Carol"}],
	});
	for (method, body) in [
		("PUT", Some(&put)),
		("PATCH", Some(&patch)),
		("DELETE", None),
	] {
		let (status, answer) = call(&app, method, "/scim/v2/Users/carol", tenant_key(), body).await;
		assert_eq!(status, StatusCode::NOT_FOUND, "{method}: {answer}");
		assert!(
			answer.to_string().contains("no such user"),
			"{method}: {answer}"
		);
		assert!(
			!answer.to_string().contains("administrator"),
			"{method}: {answer}"
		);
	}
}

/// `[api] admins = ["alice"]`: a key confined to `a.test` is refused the write
/// with the administrator message, and the unrestricted key gets the account.
#[tokio::test]
async fn an_administrator_is_changed_only_by_an_unrestricted_key() {
	let (_dir, state, _store) = tenants();
	let app = app(state.with_admins(vec!["alice".to_string()]));
	let body = json!({
		"schemas": [USER_SCHEMA],
		"userName": "alice",
		"active": true,
		"displayName": "Alice Example",
		"emails": [{"value": "alice@a.test"}],
	});
	let (status, answer) = call(
		&app,
		"PUT",
		"/scim/v2/Users/alice",
		tenant_key(),
		Some(&body),
	)
	.await;
	assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
	assert!(
		answer
			.to_string()
			.contains("an administrator account is changed only by an unrestricted key"),
		"{answer}"
	);
	let (status, answer) = call(
		&app,
		"PUT",
		"/scim/v2/Users/alice",
		unconfined_key(),
		Some(&body),
	)
	.await;
	assert!(status.is_success(), "{status} {answer}");
}
