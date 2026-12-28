//! An account of an external directory has no password here, so it keeps no
//! fingerprint and gets no refresh token. It carries a fixed credential mark,
//! which lets a code or device approval be refused once the account is gone.

use super::base::{keys, state_with_lifetimes};
use super::refresh::{MONTH, now};

fn ldap_state(dir: &std::path::Path) -> crate::api::state::ApiState {
	let keys = keys();
	let state = state_with_lifetimes(dir, &keys, 900, Some(MONTH));
	// An account of the LDAP directory: its password lives elsewhere.
	state
		.store()
		.set_ldap_accounts(vec![crate::directory_store::LdapAccount {
			name: "dora".to_string(),
			addresses: vec!["dora@example.org".to_string()],
		}]);
	state
}

async fn grant(
	state: &crate::api::state::ApiState,
	authorized: &super::super::Authorized,
) -> (axum::http::StatusCode, serde_json::Value) {
	let authz = state.authz().expect("authz");
	let response = super::super::issue::grant_tokens(state, authz, authorized, now());
	let status = response.status();
	let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
		.await
		.expect("bytes");
	(status, serde_json::from_slice(&bytes).expect("json"))
}

#[tokio::test]
async fn an_ldap_account_redeems_a_code_and_gets_an_access_token_without_a_refresh_token() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = ldap_state(dir.path());
	assert!(state.store().credential_fingerprint("dora").is_none());
	let mark = state.store().handle().current().credential_mark("dora");
	assert!(mark.is_some(), "an LDAP account carries a fixed mark");

	let scopes = crate::api::oauth::scopes::Scopes::requested(None).expect("scopes");
	let authorized = super::super::Authorized {
		account: "dora".to_string(),
		account_id: None,
		credential_mark: mark,
		scopes,
	};
	let (status, body) = grant(&state, &authorized).await;
	assert_eq!(status, axum::http::StatusCode::OK, "{body}");
	assert!(body["access_token"].is_string());
	assert!(body.get("refresh_token").is_none(), "{body}");
	assert!(!dir.path().join("oauth_refresh.json").exists());

	// Nor does a record that kept no marker survive for such an account.
	assert!(!super::super::refresh::account_unchanged(
		&state, "dora", "", None
	));
	assert!(!super::super::refresh::account_unchanged(
		&state, "dora", "sha256:x", None
	));
}

#[tokio::test]
async fn an_ldap_code_is_refused_once_the_account_is_gone_from_the_directory() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = ldap_state(dir.path());
	let mark = state.store().handle().current().credential_mark("dora");
	let scopes = crate::api::oauth::scopes::Scopes::requested(None).expect("scopes");
	let authorized = super::super::Authorized {
		account: "dora".to_string(),
		account_id: None,
		credential_mark: mark,
		scopes,
	};
	// The account leaves the directory after the code was issued.
	state.store().set_ldap_accounts(Vec::new());

	let (status, body) = grant(&state, &authorized).await;
	assert_eq!(status, axum::http::StatusCode::BAD_REQUEST, "{body}");
	assert_eq!(body["error"].as_str(), Some("invalid_grant"), "{body}");
	assert!(body.get("access_token").is_none(), "{body}");
	assert!(!dir.path().join("oauth_refresh.json").exists());
}
