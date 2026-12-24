//! A confined key creating accounts: the protected administrator names answer
//! like names nobody may take, and the other names and the administrators of
//! another tenant keep their own answers.

use axum::http::StatusCode;
use serde_json::json;

use super::base::request_with_body;
use super::fixtures::tenant_key;
use super::isolation_accounts::{admin_world, admin_world_with, unusable_and_answer};
use crate::test_support::fixtures;

/// A confined key asking for a protected administrator name gets the answer of
/// a name that is not allowed at all, so the list of administrators does not
/// show against other names.
#[tokio::test]
async fn a_protected_name_answers_like_an_unusable_one() {
	let (_world, app) = admin_world();
	let (answer, invalid) = unusable_and_answer(&app, "root").await;
	assert_eq!(answer, invalid);
}

/// The same answer when the protected name is held by an account of another
/// tenant: the reply never says that the name already exists.
#[tokio::test]
async fn a_protected_name_held_by_another_tenant_answers_like_an_unusable_one() {
	let (world, app) = admin_world();
	world
		.store
		.add(super::fixtures::account("root", "root@b.test"))
		.expect("root of tenant b");
	let (answer, invalid) = unusable_and_answer(&app, "root").await;
	assert_eq!(answer, invalid);
	assert!(
		!answer.1.to_string().contains("already exists"),
		"{}",
		answer.1
	);
}

/// A confined key creates an ordinary account, and the protection covers the
/// whole name of an administrator, not a prefix of it.
#[tokio::test]
async fn a_confined_key_creates_an_ordinary_account_and_a_name_only_containing_a_protected_one() {
	let (world, app) = admin_world();
	for name in ["dana", "rooted"] {
		let new = json!({
			"name": name,
			"addresses": [format!("{name}@a.test")],
			"password": fixtures::password(),
		});
		let (status, answer) = request_with_body(
			&app,
			"POST",
			"/api/v1/accounts",
			Some(tenant_key()),
			Some(new),
		)
		.await;
		assert_eq!(status, StatusCode::OK, "{name}: {answer}");
		assert_eq!(answer, json!({"created": name}));
		assert!(world.store.dynamic(name).is_some(), "{name} was not stored");
	}
}

/// An administrator of another tenant is not found, rather than forbidden, on
/// the password and on the two-factor routes: the scope check answers first.
#[tokio::test]
async fn another_tenants_administrator_is_not_found_on_password_and_totp() {
	let (_world, app) = admin_world_with(vec!["carol".to_string()]);
	let writes = [
		(
			"PUT",
			"/api/v1/accounts/carol/password",
			Some(json!({"password": fixtures::password()})),
		),
		("POST", "/api/v1/accounts/carol/totp", None),
		("DELETE", "/api/v1/accounts/carol/totp", None),
	];
	for (method, path, body) in writes {
		let (status, answer) =
			request_with_body(&app, method, path, Some(tenant_key()), body).await;
		assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}: {answer}");
	}
}

/// A suspended account is refused as suspended before its new password is
/// checked against the policy, and its password stays as it was.
#[tokio::test]
async fn a_suspended_account_is_refused_before_a_short_password_is_checked() {
	let (world, app) = admin_world();
	world.store.set_disabled("bob", true).expect("suspend bob");
	let before = world.store.dynamic("bob").expect("bob").password_hash;
	let (status, answer) = request_with_body(
		&app,
		"PUT",
		"/api/v1/accounts/bob/password",
		Some(tenant_key()),
		Some(json!({"password": "short"})),
	)
	.await;
	assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
	assert_eq!(answer["error"]["code"], "forbidden", "{answer}");
	assert_eq!(
		world.store.dynamic("bob").expect("bob stays").password_hash,
		before
	);
}
