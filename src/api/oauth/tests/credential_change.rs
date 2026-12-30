//! A code or a device approval given before the credential changed yields no
//! token afterwards: the redemption is refused as `invalid_grant`, the same
//! answer as for an expired code, and no refresh family is begun.

use axum::http::StatusCode;

use super::base::{keys, state_with_lifetimes};
use super::refresh::{CHALLENGE, MONTH, VERIFIER, now, post, refresh, refreshing_app};
use crate::api::{ApiState, router};
use crate::directory_store::{ResetTarget, credential_reset::hash_digest};
use crate::test_support::fixtures;

/// [`refreshing_app`] with the live directory attached, so the account's
/// protocol allowlist and lock state are read at each use.
fn directory_app(dir: &std::path::Path) -> (axum::Router, ApiState) {
	let state = state_with_lifetimes(dir, &keys(), 900, Some(MONTH));
	let handle = state.store().handle();
	let state = state.with_directory(handle);
	(router(state.clone()), state)
}

const BOB: &str = "bob@example.org";

/// Ask for a code as `login`, the first half of the authorization code grant.
pub(super) async fn code_for(app: &axum::Router, login: &str) -> String {
	let auth = format!(
		"client_id=cli&code_challenge={CHALLENGE}&code_challenge_method=S256&login={login}\
		 &password={}&scope=read",
		fixtures::password().replace(' ', "%20")
	);
	let (status, body) = post(app, "/oauth/authorize", &auth).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	body["code"].as_str().expect("code").to_string()
}

/// Exchange `code` for tokens, the second half of the grant.
pub(super) async fn redeem(app: &axum::Router, code: &str) -> (StatusCode, serde_json::Value) {
	let form =
		format!("client_id=cli&grant_type=authorization_code&code={code}&code_verifier={VERIFIER}");
	post(app, "/oauth/token", &form).await
}

pub(super) fn refused(status: StatusCode, body: &serde_json::Value) -> bool {
	status == StatusCode::BAD_REQUEST && body["error"].as_str() == Some("invalid_grant")
}

#[tokio::test]
async fn a_code_redeemed_after_a_password_change_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, state) = refreshing_app(dir.path());
	let code = code_for(&app, BOB).await;
	let new_hash = crate::smtp::auth::hash_password(&fixtures::fresh_secret()).expect("hash");
	state
		.store()
		.set_password_hash("bob", new_hash, None)
		.expect("change");
	let (status, body) = redeem(&app, &code).await;
	assert!(refused(status, &body), "{status} {body}");
	assert_eq!(super::super::refresh::live_records(dir.path()), 0);
}

#[tokio::test]
async fn a_code_redeemed_after_a_second_factor_is_enrolled_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, state) = refreshing_app(dir.path());
	let code = code_for(&app, BOB).await;
	state
		.store()
		.set_totp("bob", Some("JBSWY3DPEHPK3PXP".to_string()))
		.expect("enroll");
	let (status, body) = redeem(&app, &code).await;
	assert!(refused(status, &body), "{status} {body}");
	assert_eq!(super::super::refresh::live_records(dir.path()), 0);
}

#[tokio::test]
async fn a_code_redeemed_after_a_sign_out_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, state) = refreshing_app(dir.path());
	let code = code_for(&app, BOB).await;
	state.store().sign_out("bob").expect("sign out");
	let (status, body) = redeem(&app, &code).await;
	assert!(refused(status, &body), "{status} {body}");
	assert_eq!(super::super::refresh::live_records(dir.path()), 0);
}

#[tokio::test]
async fn a_code_redeemed_while_the_account_is_disabled_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, state) = refreshing_app(dir.path());
	let code = code_for(&app, BOB).await;
	state.store().set_disabled("bob", true).expect("disable");
	let (status, body) = redeem(&app, &code).await;
	assert!(refused(status, &body), "{status} {body}");
	assert_eq!(super::super::refresh::live_records(dir.path()), 0);
}

#[tokio::test]
async fn a_code_redeemed_after_the_account_was_disabled_and_enabled_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, state) = refreshing_app(dir.path());
	let code = code_for(&app, BOB).await;
	state.store().set_disabled("bob", true).expect("disable");
	state.store().set_disabled("bob", false).expect("enable");
	let (status, body) = redeem(&app, &code).await;
	assert!(refused(status, &body), "{status} {body}");
	assert_eq!(super::super::refresh::live_records(dir.path()), 0);
}

#[tokio::test]
async fn a_device_approved_before_a_password_change_is_refused_when_polled() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, state) = refreshing_app(dir.path());
	let (status, grant) = post(&app, "/oauth/device_authorization", "client_id=cli").await;
	assert_eq!(status, StatusCode::OK, "{grant}");
	let device_code = grant["device_code"].as_str().expect("device_code");
	let user_code = grant["user_code"].as_str().expect("user_code");
	let approve = format!(
		"user_code={user_code}&login={BOB}&password={}",
		fixtures::password().replace(' ', "%20")
	);
	let (status, body) = post(&app, "/oauth/device/approve", &approve).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	let new_hash = crate::smtp::auth::hash_password(&fixtures::fresh_secret()).expect("hash");
	state
		.store()
		.set_password_hash("bob", new_hash, None)
		.expect("change");
	let form = format!(
		"client_id=cli&grant_type=urn:ietf:params:oauth:grant-type:device_code&device_code={device_code}"
	);
	let (status, body) = post(&app, "/oauth/token", &form).await;
	assert!(refused(status, &body), "{status} {body}");
}

#[tokio::test]
async fn a_code_redeemed_with_nothing_changed_still_yields_tokens() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, _state) = refreshing_app(dir.path());
	let code = code_for(&app, BOB).await;
	let (status, body) = redeem(&app, &code).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert!(body["access_token"].as_str().is_some(), "{body}");
	assert!(body["refresh_token"].as_str().is_some(), "{body}");
	assert_eq!(super::super::refresh::live_records(dir.path()), 1);
}

#[tokio::test]
async fn another_accounts_change_does_not_refuse_a_code() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, state) = refreshing_app(dir.path());
	let code = code_for(&app, BOB).await;
	state
		.store()
		.add(crate::directory_store::DynamicAccount {
			name: "carol".to_string(),
			addresses: vec!["carol@example.org".to_string()],
			password_hash: crate::smtp::auth::hash_password(fixtures::password()).expect("hash"),
			..crate::directory_store::DynamicAccount::default()
		})
		.expect("add carol");
	let new_hash = crate::smtp::auth::hash_password(&fixtures::fresh_secret()).expect("hash");
	state
		.store()
		.set_password_hash("carol", new_hash, None)
		.expect("change");
	let (status, body) = redeem(&app, &code).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert!(body["access_token"].as_str().is_some(), "{body}");
}

#[tokio::test]
async fn a_code_redeemed_after_the_api_protocol_is_closed_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, state) = directory_app(dir.path());
	let code = code_for(&app, BOB).await;
	state
		.store()
		.set_allowed_protocols("bob", Some(vec![crate::config::Protocol::Imap]))
		.expect("close api");
	let (status, body) = redeem(&app, &code).await;
	assert!(refused(status, &body), "{status} {body}");
	assert_eq!(super::super::refresh::live_records(dir.path()), 0);
}

#[tokio::test]
async fn a_code_redeemed_while_the_account_is_locked_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, state) = refreshing_app(dir.path());
	let code = code_for(&app, BOB).await;
	state.store().set_disabled("bob", true).expect("lock");
	assert!(state.store().is_locked("bob"));
	let (status, body) = redeem(&app, &code).await;
	assert!(refused(status, &body), "{status} {body}");
	assert_eq!(super::super::refresh::live_records(dir.path()), 0);
}

#[tokio::test]
async fn a_code_redeemed_while_a_credential_reset_is_pending_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, state) = refreshing_app(dir.path());
	let code = code_for(&app, BOB).await;
	let digest = hash_digest(&state.store().dynamic("bob").expect("bob").password_hash);
	let placeholder = crate::smtp::auth::hash_password(&fixtures::fresh_secret()).expect("hash");
	let reset = ResetTarget {
		name: "bob".to_string(),
		digest,
	};
	state
		.store()
		.reset_credentials(&[reset], &placeholder)
		.expect("reset");
	assert!(state.store().is_locked("bob"));
	let (status, body) = redeem(&app, &code).await;
	assert!(refused(status, &body), "{status} {body}");
	assert_eq!(super::super::refresh::live_records(dir.path()), 0);
}

#[tokio::test]
async fn an_unknown_name_is_not_usable() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (_app, state) = refreshing_app(dir.path());
	assert!(!super::super::refresh::account_usable(
		&state,
		"nobody@example.org"
	));
}

#[tokio::test]
async fn a_refresh_token_used_after_the_api_protocol_is_closed_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, state) = directory_app(dir.path());
	let code = code_for(&app, BOB).await;
	let (status, body) = redeem(&app, &code).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	let token = body["refresh_token"]
		.as_str()
		.expect("refresh_token")
		.to_string();
	state
		.store()
		.set_allowed_protocols("bob", Some(vec![crate::config::Protocol::Imap]))
		.expect("close api");
	let (status, body) = refresh(&app, &token).await;
	assert!(refused(status, &body), "{status} {body}");
	assert_eq!(super::super::refresh::live_records(dir.path()), 0);
}

#[tokio::test]
async fn a_code_redeemed_by_another_client_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, _state) = refreshing_app(dir.path());
	let code = code_for(&app, BOB).await;
	let form = format!(
		"client_id=other&grant_type=authorization_code&code={code}&code_verifier={VERIFIER}"
	);
	let (status, body) = post(&app, "/oauth/token", &form).await;
	assert!(refused(status, &body), "{status} {body}");
}

#[tokio::test]
async fn a_device_code_polled_by_another_client_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, _state) = refreshing_app(dir.path());
	let (status, grant) = post(&app, "/oauth/device_authorization", "client_id=cli").await;
	assert_eq!(status, StatusCode::OK, "{grant}");
	let device_code = grant["device_code"].as_str().expect("device_code");
	let user_code = grant["user_code"].as_str().expect("user_code");
	let approve = format!(
		"user_code={user_code}&login={BOB}&password={}",
		fixtures::password().replace(' ', "%20")
	);
	let (status, body) = post(&app, "/oauth/device/approve", &approve).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	let form = format!(
		"client_id=other&grant_type=urn:ietf:params:oauth:grant-type:device_code&device_code={device_code}"
	);
	let (status, body) = post(&app, "/oauth/token", &form).await;
	assert!(refused(status, &body), "{status} {body}");
}

/// Begin a refresh family for `bob` at the store, bound to `credential`.
fn start_family_for(dir: &std::path::Path, token: &str, credential: &str) {
	let access = super::super::refresh::Issued::new("jti-test", now() + 900);
	let first = super::super::refresh::FirstToken {
		token,
		family: token,
		account: "bob",
		account_id: None,
		scope: "read",
		credential,
		access: &access,
	};
	super::super::refresh::start_family(
		dir,
		&first,
		now() + MONTH,
		now(),
		&super::super::refresh::SessionCap::legacy(),
	)
	.expect("start");
}

/// Grant tokens for an authorization made by an external account, as the
/// code endpoint does after the account is looked up.
async fn grant_for(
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

#[tokio::test]
async fn an_sql_account_with_a_kept_identifier_redeems_and_refreshes() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, state) = refreshing_app(dir.path());
	state.store().assign_account_ids().expect("assign");
	state
		.store()
		.set_sql_accounts(vec![crate::directory_store::SqlAccount {
			name: "erin".to_string(),
			addresses: vec!["erin@example.org".to_string()],
			password_hash: Some(
				crate::smtp::auth::hash_password(fixtures::password()).expect("hash"),
			),
		}]);
	assert!(state.store().account_id("erin").is_some());
	let code = code_for(&app, "erin@example.org").await;
	let (status, body) = redeem(&app, &code).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	let token = body["refresh_token"]
		.as_str()
		.expect("refresh_token")
		.to_string();
	let (status, body) = refresh(&app, &token).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert!(body["access_token"].is_string(), "{body}");
}

#[tokio::test]
async fn an_ldap_account_with_a_kept_identifier_gets_tokens() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (_app, state) = refreshing_app(dir.path());
	state.store().assign_account_ids().expect("assign");
	state
		.store()
		.set_ldap_accounts(vec![crate::directory_store::LdapAccount {
			name: "dora".to_string(),
			addresses: vec!["dora@example.org".to_string()],
		}]);
	let authorized = super::super::Authorized {
		account: "dora".to_string(),
		account_id: state.store().account_id("dora"),
		credential_mark: state.store().handle().current().credential_mark("dora"),
		scopes: crate::api::oauth::scopes::Scopes::requested(None).expect("scopes"),
	};
	assert!(authorized.account_id.is_some());
	let (status, body) = grant_for(&state, &authorized).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert!(body["access_token"].is_string(), "{body}");
	assert!(body.get("refresh_token").is_none(), "{body}");
}

#[tokio::test]
async fn a_refresh_family_bound_to_a_malformed_mark_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, state) = refreshing_app(dir.path());
	let mark = state
		.store()
		.handle()
		.current()
		.credential_mark("bob")
		.expect("mark");
	start_family_for(dir.path(), "token-good", &format!("cg:{mark}"));
	start_family_for(dir.path(), "token-garbage", "cg:not-a-number");
	// The control: the same family with its real mark does refresh.
	let (status, body) = refresh(&app, "token-good").await;
	assert_eq!(status, StatusCode::OK, "{body}");
	let (status, body) = refresh(&app, "token-garbage").await;
	assert!(refused(status, &body), "{status} {body}");
}

#[tokio::test]
async fn an_older_fingerprint_record_refreshes_until_the_password_changes() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, state) = refreshing_app(dir.path());
	let fingerprint = state
		.store()
		.credential_fingerprint("bob")
		.expect("fingerprint");
	start_family_for(dir.path(), "token-old-a", &fingerprint);
	start_family_for(dir.path(), "token-old-b", &fingerprint);
	let (status, body) = refresh(&app, "token-old-a").await;
	assert_eq!(status, StatusCode::OK, "{body}");
	let new_hash = crate::smtp::auth::hash_password(&fixtures::fresh_secret()).expect("hash");
	state
		.store()
		.set_password_hash("bob", new_hash, None)
		.expect("change");
	let (status, body) = refresh(&app, "token-old-b").await;
	assert!(refused(status, &body), "{status} {body}");
}
