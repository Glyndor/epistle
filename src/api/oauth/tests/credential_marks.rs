//! The credential mark an account holds decides who may redeem a code or
//! refresh a family: a family bound to a mark the account no longer holds ends,
//! and a code whose recorded mark differs from the one held is refused.

use axum::http::StatusCode;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;

use super::super::refresh as rt;
use super::base::{keys, state_with_lifetimes};
use super::credential_change::refused;
use super::refresh::{MONTH, now, refresh, refreshing_app, sign_in};
use crate::api::{ApiState, router};
use crate::directory_store::{DynamicAccount, LdapAccount};
use crate::smtp::auth::hash_password;
use crate::test_support::fixtures;

const BOB: &str = "bob@example.org";

/// Begin a refresh family for `account` at the store, bound to `credential`.
fn start_family(dir: &std::path::Path, token: &str, account: &str, credential: &str) {
	let access = rt::Issued::new("jti-marks", now() + 900);
	let first = rt::FirstToken {
		token,
		family: token,
		account,
		account_id: None,
		scope: "read",
		credential,
		access: &access,
	};
	rt::start_family(dir, &first, now() + MONTH, now(), &rt::SessionCap::legacy()).expect("start");
}

/// Grant tokens for an authorization built by hand, as the code endpoint does
/// after the account is looked up.
async fn grant(
	state: &ApiState,
	authorized: &super::super::Authorized,
) -> (StatusCode, serde_json::Value) {
	let authz = state.authz().expect("authz");
	let response = super::super::issue::grant_tokens(state, authz, authorized, now());
	let status = response.status();
	let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
		.await
		.expect("bytes");
	(status, serde_json::from_slice(&bytes).expect("json"))
}

/// The claims of a JWT, read without verifying it.
fn claims_of(jwt: &str) -> serde_json::Value {
	let payload = jwt.split('.').nth(1).expect("payload");
	serde_json::from_slice(&B64URL.decode(payload).expect("base64")).expect("json")
}

#[tokio::test]
async fn a_code_recorded_without_a_mark_is_refused_once_the_account_holds_one() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = state_with_lifetimes(dir.path(), &keys(), 900, Some(MONTH));
	state
		.store()
		.add(DynamicAccount {
			name: "carol".to_string(),
			addresses: vec!["carol@example.org".to_string()],
			password_hash: hash_password(fixtures::password()).expect("hash"),
			..DynamicAccount::default()
		})
		.expect("add carol");
	assert!(
		state
			.store()
			.handle()
			.current()
			.credential_mark("carol")
			.is_some(),
		"a credential makes the mark Some"
	);
	let scopes = crate::api::oauth::scopes::Scopes::requested(None).expect("scopes");
	// The code was recorded before the credential existed: no mark, same id.
	let authorized = super::super::Authorized {
		account: "carol".to_string(),
		account_id: state.store().account_id("carol"),
		credential_mark: None,
		scopes,
	};
	let (status, body) = grant(&state, &authorized).await;
	assert!(refused(status, &body), "{status} {body}");
	assert!(body.get("access_token").is_none(), "{body}");
	assert!(body.get("refresh_token").is_none(), "{body}");
	assert_eq!(super::super::refresh::live_records(dir.path()), 0);
}

#[tokio::test]
async fn a_family_bound_to_a_mark_text_other_than_the_held_one_ends_on_refresh() {
	for credential in ["cg:07", "cg:+7"] {
		let dir = tempfile::tempdir().expect("tempdir");
		let (app, _state) = refreshing_app(dir.path());
		start_family(dir.path(), "rt-mark", "bob", credential);
		let (status, body) = refresh(&app, "rt-mark").await;
		assert!(refused(status, &body), "{credential}: {status} {body}");
		assert_eq!(rt::live_records(dir.path()), 0, "{credential}");
	}
}

#[tokio::test]
async fn a_family_with_an_empty_credential_ends_on_refresh() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, _state) = refreshing_app(dir.path());
	start_family(dir.path(), "rt-empty", "bob", "");
	let (status, body) = refresh(&app, "rt-empty").await;
	assert!(refused(status, &body), "{status} {body}");
	assert_eq!(rt::live_records(dir.path()), 0);
}

#[tokio::test]
async fn a_cg_access_token_carries_the_held_mark_and_the_family_ends_with_a_password_change() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, state) = refreshing_app(dir.path());
	let body = sign_in(&app, BOB, "read").await;
	let mark = state
		.store()
		.handle()
		.current()
		.credential_mark("bob")
		.expect("bob holds a mark");
	let claims = claims_of(body["access_token"].as_str().expect("access token"));
	assert_eq!(
		claims["cg"].as_str(),
		Some(mark.to_string().as_str()),
		"{claims}"
	);

	let first = body["refresh_token"].as_str().expect("refresh token");
	let (status, rotated) = refresh(&app, first).await;
	assert_eq!(status, StatusCode::OK, "{rotated}");
	let next = rotated["refresh_token"].as_str().expect("rotated token");

	let new_hash = hash_password(&fixtures::fresh_secret()).expect("hash");
	state
		.store()
		.set_password_hash("bob", new_hash, None)
		.expect("change");
	let (status, body) = refresh(&app, next).await;
	assert!(refused(status, &body), "{status} {body}");
	assert_eq!(rt::live_records(dir.path()), 0);
}

#[tokio::test]
async fn an_external_family_ends_once_its_account_leaves_the_directory() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = state_with_lifetimes(dir.path(), &keys(), 900, Some(MONTH));
	// The directory is attached so that refresh reads the live accounts.
	let handle = state.store().handle();
	let state = state.with_directory(handle);
	let app = router(state.clone());
	state.store().set_ldap_accounts(vec![LdapAccount {
		name: "dora".to_string(),
		addresses: vec!["dora@example.org".to_string()],
	}]);
	let mark = state
		.store()
		.handle()
		.current()
		.credential_mark("dora")
		.expect("an LDAP account carries a fixed mark");
	start_family(dir.path(), "rt-dora", "dora", &rt::mark_record(mark));

	let (status, body) = refresh(&app, "rt-dora").await;
	assert_eq!(status, StatusCode::OK, "{body}");
	let next = body["refresh_token"].as_str().expect("rotated token");

	// The fake LDAP list can only add or remove accounts, so removal stands in
	// for the account being disabled.
	state.store().set_ldap_accounts(Vec::new());
	let (status, body) = refresh(&app, next).await;
	assert!(refused(status, &body), "{status} {body}");
	assert_eq!(rt::live_records(dir.path()), 0);
}
