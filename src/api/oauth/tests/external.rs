//! An account of an external directory holds no identifier: its grants carry
//! none and it gets no refresh token, which could not tell a changed password.

use super::base::{keys, state_with_lifetimes};
use super::refresh::{MONTH, now};

#[tokio::test]
async fn an_account_without_a_credential_marker_gets_no_refresh_token_and_none_is_accepted() {
	let dir = tempfile::tempdir().expect("tempdir");
	let keys = keys();
	let state = state_with_lifetimes(dir.path(), &keys, 900, Some(MONTH));
	// An account of the LDAP directory: its password lives elsewhere.
	state
		.store()
		.set_ldap_accounts(vec![crate::directory_store::LdapAccount {
			name: "dora".to_string(),
			addresses: vec!["dora@example.org".to_string()],
		}]);
	assert!(state.store().credential_fingerprint("dora").is_none());

	let authz = state.authz().expect("authz");
	let scopes = crate::api::oauth::scopes::Scopes::requested(None).expect("scopes");
	let authorized = super::super::Authorized {
		account: "dora".to_string(),
		account_id: None,
		scopes,
	};
	let response = super::super::issue::grant_tokens(&state, authz, &authorized, now());
	let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
		.await
		.expect("bytes");
	let body: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
	assert!(body["access_token"].is_string());
	assert!(body.get("refresh_token").is_none(), "{body}");
	assert!(!dir.path().join("oauth_refresh.json").exists());

	// Nor does a record that kept no marker survive for such an account.
	assert!(!super::super::refresh::account_unchanged(
		&state, "dora", ""
	));
	assert!(!super::super::refresh::account_unchanged(
		&state, "dora", "sha256:x"
	));
}
