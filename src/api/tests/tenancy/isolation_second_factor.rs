//! A confined key does not confirm a second factor, nor replace recovery codes,
//! on an account it does not reach or may not write.

use axum::http::StatusCode;
use serde_json::json;

use super::base::request_with_body;
use super::fixtures::{tenant_key, world};
use super::isolation_accounts::admin_world;
use super::*;

#[tokio::test]
async fn the_second_factor_of_another_tenants_account_is_out_of_reach() {
	let world = world();
	let app = router(world.state.clone());
	for (path, body) in [
		(
			"/api/v1/accounts/carol/totp/confirm",
			Some(json!({ "code": "123456" })),
		),
		("/api/v1/accounts/carol/totp/recovery-codes", None),
	] {
		let (status, answer) =
			request_with_body(&app, "POST", path, Some(tenant_key()), body).await;
		assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {answer}");
	}
	let carol = world.store.dynamic("carol").expect("carol");
	assert!(carol.totp_secret.is_none());
}

#[tokio::test]
async fn a_confined_key_does_not_write_an_administrators_second_factor() {
	let (world, app) = admin_world();
	let before = world.store.dynamic("alice").expect("alice");
	for (path, body) in [
		(
			"/api/v1/accounts/alice/totp/confirm",
			Some(json!({ "code": "123456" })),
		),
		("/api/v1/accounts/alice/totp/recovery-codes", None),
	] {
		let (status, answer) =
			request_with_body(&app, "POST", path, Some(tenant_key()), body).await;
		assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {answer}");
	}
	let after = world.store.dynamic("alice").expect("alice stays");
	assert_eq!(after.totp_secret, before.totp_secret);
}
