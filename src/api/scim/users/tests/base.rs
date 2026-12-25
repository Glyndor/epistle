use super::*;
use crate::api::api_keys::Scope;
use crate::api::scim::tests::tenants::{tenant_key, tenants};
use crate::api::state::MatchedAuth;
use crate::directory_store::{AccountId, WireTarget};
use axum::http::StatusCode;

#[test]
fn filter_parser_accepts_user_name_eq() {
	assert_eq!(
		parse_user_name_eq(r#"userName eq "alice""#).unwrap(),
		"alice"
	);
}

#[test]
fn filter_parser_honours_string_escapes() {
	assert_eq!(parse_user_name_eq(r#"userName eq "a\"b""#).unwrap(), "a\"b");
	assert_eq!(parse_user_name_eq(r#"userName eq "a\\b""#).unwrap(), "a\\b");
}

#[test]
fn filter_parser_rejects_other_expressions() {
	assert!(parse_user_name_eq("displayName eq \"Alice\"").is_err());
	assert!(parse_user_name_eq("userName co \"al\"").is_err());
	assert!(parse_user_name_eq("userName eq alice").is_err());
}

fn tenant_auth() -> MatchedAuth {
	MatchedAuth {
		token: Some(tenant_key().to_string()),
		client_ip: None,
		configured: false,
		acceptable_scopes: vec![Scope::Scim],
		account_scoped: false,
	}
}

#[test]
fn an_identifier_the_account_holds_is_answered_with_the_account() {
	let (_dir, state, store) = tenants();
	let id = store
		.account_id("alice")
		.expect("alice holds an identifier");
	let answer = answer_in_scope(
		&state,
		&tenant_auth(),
		&WireTarget::Id {
			name: "alice".to_string(),
			id,
		},
	);
	let Ok(account) = answer else {
		panic!("alice is inside the tenant's domains and holds this identifier");
	};
	assert_eq!(account.name, "alice");
	assert_eq!(account.id, Some(id));
}

#[test]
fn an_identifier_no_account_holds_is_answered_as_missing_and_names_no_account() {
	let (_dir, state, _store) = tenants();
	let answer = answer_in_scope(
		&state,
		&tenant_auth(),
		&WireTarget::Id {
			name: "alice".to_string(),
			id: AccountId::new(),
		},
	);
	let Err(error) = answer else {
		panic!("an identifier nobody holds must not be answered with an account");
	};
	assert_eq!(error.status, StatusCode::NOT_FOUND);
	let text = format!("{error:?}");
	assert!(text.contains("no such user"), "{text}");
	assert!(
		!text.contains("alice") && !text.contains("a.test"),
		"the answer names the account: {text}"
	);
}
