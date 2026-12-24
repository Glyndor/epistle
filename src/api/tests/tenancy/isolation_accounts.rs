//! A confined key reaches only its own tenant's accounts, archive,
//! masked addresses, credentials and counters.

use axum::http::StatusCode;
use serde_json::json;

use super::base::{TOKEN, request, request_with_body};
use super::fixtures::{tenant_key, world};
use super::*;
use crate::test_support::fixtures;

#[tokio::test]
async fn masked_addresses_of_another_tenants_account_are_out_of_reach() {
	let world = world();
	let app = router(world.state.clone());
	let (status, _) = request(
		&app,
		"GET",
		"/api/v1/accounts/carol/masked",
		Some(tenant_key()),
	)
	.await;
	assert_eq!(status, StatusCode::NOT_FOUND);
	let (status, _) = request_with_body(
		&app,
		"POST",
		"/api/v1/accounts/carol/masked",
		Some(tenant_key()),
		Some(json!({"label": "evil"})),
	)
	.await;
	assert_eq!(status, StatusCode::NOT_FOUND);
	assert_eq!(
		world.store.list_masked("carol").len(),
		1,
		"no alias was minted"
	);
	let address = world.store.list_masked("carol")[0].address.clone();
	let path = format!("/api/v1/accounts/carol/masked/{address}");
	let off = Some(json!({"enabled": false}));
	let (status, _) = request_with_body(&app, "PATCH", &path, Some(tenant_key()), off).await;
	assert_eq!(status, StatusCode::NOT_FOUND);
	let (status, _) = request(&app, "DELETE", &path, Some(tenant_key())).await;
	assert_eq!(status, StatusCode::NOT_FOUND);
	assert!(
		world.store.list_masked("carol")[0].enabled,
		"the alias is untouched"
	);
	let (status, _) = request_with_body(
		&app,
		"POST",
		"/api/v1/accounts/alice/masked",
		Some(tenant_key()),
		Some(json!({"label": "shop"})),
	)
	.await;
	assert_eq!(status, StatusCode::CREATED);
}

#[tokio::test]
async fn the_archive_of_another_tenants_account_is_out_of_reach() {
	let world = world();
	let app = router(world.state.clone());
	let (status, _) = request(
		&app,
		"GET",
		"/api/v1/accounts/carol/archive",
		Some(tenant_key()),
	)
	.await;
	assert_eq!(status, StatusCode::NOT_FOUND);
	let path = format!(
		"/api/v1/accounts/carol/archive/{}/restore",
		world.carol_archived
	);
	let (status, _) = request(&app, "POST", &path, Some(tenant_key())).await;
	assert_eq!(status, StatusCode::NOT_FOUND);
	let (status, listed) = request(
		&app,
		"GET",
		"/api/v1/accounts/carol/archive",
		Some(TOKEN.as_str()),
	)
	.await;
	assert_eq!(status, StatusCode::OK);
	assert_eq!(
		listed["entries"].as_array().expect("entries").len(),
		1,
		"still archived"
	);
}

#[tokio::test]
async fn credential_verification_does_not_confirm_another_tenants_password() {
	let world = world();
	let app = router(world.state.clone());
	let verify = |name: &str| Some(json!({"name": name, "password": fixtures::password()}));
	for name in ["carol", "carol@b.test"] {
		let (status, body) = request_with_body(
			&app,
			"POST",
			"/api/v1/auth/verify",
			Some(tenant_key()),
			verify(name),
		)
		.await;
		assert_eq!(status, StatusCode::OK);
		assert_eq!(body["valid"], false, "{name} is not this key's to check");
	}
	let (_, own) = request_with_body(
		&app,
		"POST",
		"/api/v1/auth/verify",
		Some(tenant_key()),
		verify("alice"),
	)
	.await;
	assert_eq!(own["valid"], true);
	let (_, any) = request_with_body(
		&app,
		"POST",
		"/api/v1/auth/verify",
		Some(TOKEN.as_str()),
		verify("carol"),
	)
	.await;
	assert_eq!(any["valid"], true, "the configured token verifies anyone");
}

#[tokio::test]
async fn the_status_counters_cover_only_the_tenants_own_scope() {
	let world = world();
	let app = router(world.state.clone());
	let (status, own) = request(&app, "GET", "/api/v1/status", Some(tenant_key())).await;
	assert_eq!(status, StatusCode::OK);
	assert_eq!(own["domains"], 1);
	assert_eq!(own["accounts"], 1);
	assert!(
		own.get("queue_size").is_none(),
		"the queue is shared: {own}"
	);
	let (_, all) = request(&app, "GET", "/api/v1/status", Some(TOKEN.as_str())).await;
	assert_eq!(all["domains"], 2);
	assert_eq!(all["accounts"], 2);
	assert_eq!(all["queue_size"], 3);
}

#[tokio::test]
async fn two_factor_and_display_name_of_another_tenants_account_are_out_of_reach() {
	let world = world();
	let app = router(world.state.clone());
	let (status, _) = request(
		&app,
		"POST",
		"/api/v1/accounts/carol/totp",
		Some(tenant_key()),
	)
	.await;
	assert_eq!(status, StatusCode::NOT_FOUND);
	let (status, _) = request(
		&app,
		"DELETE",
		"/api/v1/accounts/carol/totp",
		Some(tenant_key()),
	)
	.await;
	assert_eq!(status, StatusCode::NOT_FOUND);
	assert!(
		world
			.store
			.dynamic("carol")
			.expect("carol")
			.totp_secret
			.is_none()
	);
	let (status, _) = request_with_body(
		&app,
		"PUT",
		"/api/v1/accounts/carol/display_name",
		Some(tenant_key()),
		Some(json!({"display_name": "CEO"})),
	)
	.await;
	assert_eq!(status, StatusCode::NOT_FOUND);
	assert_eq!(
		world.store.dynamic("carol").expect("carol").display_name,
		None
	);
}

#[tokio::test]
async fn an_account_name_held_by_another_tenant_answers_like_an_unusable_one() {
	let world = world();
	let app = router(world.state.clone());
	let create = |name: &str| {
		Some(json!({
			"name": name,
			"addresses": ["new@a.test"],
			"password": "correct horse battery staple",
		}))
	};
	let (taken_status, taken) = request_with_body(
		&app,
		"POST",
		"/api/v1/accounts",
		Some(tenant_key()),
		create("carol"),
	)
	.await;
	let (bad_status, bad) = request_with_body(
		&app,
		"POST",
		"/api/v1/accounts",
		Some(tenant_key()),
		create("Not A Name!"),
	)
	.await;
	assert_eq!(taken_status, bad_status);
	assert_eq!(
		taken, bad,
		"the answer must not say the name exists elsewhere"
	);
}

fn create_body(name: &str, address: &str) -> Option<serde_json::Value> {
	Some(json!({
		"name": name,
		"addresses": [address],
		"password": "correct horse battery staple",
	}))
}

/// What a key confined to `a.test` is answered when it creates `name`, next to
/// the answer for a name that is not allowed at all.
pub(super) async fn unusable_and_answer(
	app: &axum::Router,
	name: &str,
) -> (
	(StatusCode, serde_json::Value),
	(StatusCode, serde_json::Value),
) {
	let answer = request_with_body(
		app,
		"POST",
		"/api/v1/accounts",
		Some(tenant_key()),
		create_body(name, "new@a.test"),
	)
	.await;
	let invalid = request_with_body(
		app,
		"POST",
		"/api/v1/accounts",
		Some(tenant_key()),
		create_body("Not A Name!", "new@a.test"),
	)
	.await;
	(answer, invalid)
}

#[tokio::test]
async fn a_sql_account_of_another_tenant_in_other_capitals_answers_like_an_unusable_name() {
	let world = world();
	world
		.store
		.set_sql_accounts(vec![crate::directory_store::SqlAccount {
			name: "CAROL-EXT".to_string(),
			addresses: vec!["external@b.test".to_string()],
			password_hash: None,
		}]);
	let app = router(world.state.clone());
	let (answer, invalid) = unusable_and_answer(&app, "carol-ext").await;
	assert_eq!(answer, invalid);
}

#[tokio::test]
async fn an_ldap_account_of_another_tenant_in_other_capitals_answers_like_an_unusable_name() {
	let world = world();
	world
		.store
		.set_ldap_accounts(vec![crate::directory_store::LdapAccount {
			name: "CAROL-EXT".to_string(),
			addresses: vec!["external@b.test".to_string()],
		}]);
	let app = router(world.state.clone());
	let (answer, invalid) = unusable_and_answer(&app, "carol-ext").await;
	assert_eq!(answer, invalid);
}

#[tokio::test]
async fn an_account_name_the_key_itself_holds_keeps_its_precise_answer() {
	let world = world();
	let app = router(world.state.clone());
	let (status, body) = request_with_body(
		&app,
		"POST",
		"/api/v1/accounts",
		Some(tenant_key()),
		create_body("alice", "alice2@a.test"),
	)
	.await;
	assert_eq!(status, StatusCode::BAD_REQUEST);
	assert!(body.to_string().contains("alice already exists"), "{body}");
}

#[tokio::test]
async fn a_name_another_process_took_after_this_one_loaded_answers_like_an_unusable_name() {
	let world = world();
	// A second store over the same directory, as another process would be.
	let other = crate::directory_store::AccountStore::open(
		world.state.data_dir(),
		vec!["a.test".to_string(), "b.test".to_string()],
		std::collections::HashMap::new(),
		Vec::new(),
	)
	.expect("second store");
	other
		.add(super::fixtures::account("late", "late@b.test"))
		.expect("late");
	assert!(
		world.store.dynamic("late").is_none(),
		"the server's own copy does not know the account yet"
	);
	let app = router(world.state.clone());
	let (answer, invalid) = unusable_and_answer(&app, "late").await;
	assert_eq!(answer, invalid);
}

#[tokio::test]
async fn an_account_name_shaped_like_a_uuid_is_refused() {
	let world = world();
	let app = router(world.state.clone());
	let (status, _) = request_with_body(
		&app,
		"POST",
		"/api/v1/accounts",
		Some(TOKEN.as_str()),
		Some(json!({
			"name": "123e4567-e89b-42d3-a456-426614174000",
			"addresses": ["new@a.test"],
			"password": "correct horse battery staple",
		})),
	)
	.await;
	assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// The two-tenant world with `alice` as an administrator (and `root`, not yet
/// made), and a `scim` key confined to her domain.
pub(super) fn admin_world() -> (super::fixtures::World, axum::Router) {
	admin_world_with(vec!["alice".to_string(), "root".to_string()])
}

/// [`admin_world`] with the `[api] admins` list given.
pub(super) fn admin_world_with(admins: Vec<String>) -> (super::fixtures::World, axum::Router) {
	let world = world();
	let dir = world.state.data_dir().to_path_buf();
	let mut keys = crate::api::ApiKeyStore::open(&dir).expect("key store");
	keys.add(crate::api::api_keys::ApiKey {
		grants: Vec::new(),
		label: "tenant-a-scim".to_string(),
		hash: crate::api::api_keys::sha256_hash(scim_key()),
		expires_at: None,
		ip_cidr: None,
		scopes: vec!["scim".to_string()],
		domains: vec!["a.test".to_string()],
		account: None,
		auto_submitted: false,
		account_id: None,
	})
	.expect("add key");
	drop(keys);
	world
		.store
		.add(super::fixtures::account("bob", "bob@a.test"))
		.expect("bob");
	let state = ApiState::new(
		&crate::smtp::auth::tests::base::hash(TOKEN.as_str()),
		dir.clone(),
		vec!["a.test".to_string(), "b.test".to_string()],
		world.store.clone(),
		crate::storage::FsSpool::open(&dir).expect("spool"),
	)
	.with_directory(world.store.handle())
	.with_admins(admins);
	(world, router(state))
}

pub(super) fn scim_key() -> &'static str {
	"confined-scim-key-of-tenant-a"
}

/// Every REST write that would take over or remove the account `name`.
pub(super) fn admin_writes(name: &str) -> Vec<(&'static str, String, Option<serde_json::Value>)> {
	let base = format!("/api/v1/accounts/{name}");
	vec![
		(
			"PUT",
			format!("{base}/password"),
			Some(json!({"password": fixtures::password()})),
		),
		("POST", format!("{base}/totp"), None),
		("DELETE", format!("{base}/totp"), None),
		(
			"POST",
			format!("{base}/addresses"),
			Some(json!({"address": format!("{name}.extra@a.test")})),
		),
		(
			"DELETE",
			format!("{base}/addresses/{name}.extra@a.test"),
			None,
		),
		("DELETE", format!("{base}?queue=discard"), None),
	]
}

#[tokio::test]
async fn a_confined_key_does_not_write_an_administrator_account() {
	let (world, app) = admin_world();
	let before = world.store.dynamic("alice").expect("alice");
	for (method, path, body) in admin_writes("alice") {
		let (status, answer) =
			request_with_body(&app, method, &path, Some(tenant_key()), body).await;
		assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}: {answer}");
	}
	let after = world.store.dynamic("alice").expect("alice stays");
	assert_eq!(after.password_hash, before.password_hash);
	assert_eq!(after.addresses, before.addresses);
	assert_eq!(after.totp_secret, before.totp_secret);
	let new =
		json!({"name": "root", "addresses": ["root@a.test"], "password": fixtures::password()});
	let (status, answer) = request_with_body(
		&app,
		"POST",
		"/api/v1/accounts",
		Some(tenant_key()),
		Some(new),
	)
	.await;
	assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
	assert!(world.store.dynamic("root").is_none());
}

#[tokio::test]
async fn an_unrestricted_key_writes_an_administrator_and_a_confined_one_the_others() {
	for (name, key) in [("alice", TOKEN.as_str()), ("bob", tenant_key())] {
		let (world, app) = admin_world();
		for (method, path, body) in admin_writes(name) {
			let (status, answer) = request_with_body(&app, method, &path, Some(key), body).await;
			assert!(status.is_success(), "{method} {path}: {status} {answer}");
		}
		assert!(world.store.dynamic(name).is_none(), "{name} was removed");
	}
	let (_world, app) = admin_world();
	let new =
		json!({"name": "root", "addresses": ["root@a.test"], "password": fixtures::password()});
	let (status, answer) = request_with_body(
		&app,
		"POST",
		"/api/v1/accounts",
		Some(TOKEN.as_str()),
		Some(new),
	)
	.await;
	assert!(status.is_success(), "{status} {answer}");
}

#[tokio::test]
async fn a_confined_scim_key_does_not_write_an_administrator_account() {
	let (world, app) = admin_world();
	let before = world.store.dynamic("alice").expect("alice");
	let replace = json!({
		"userName": "alice",
		"active": true,
		"emails": [{"value": "alice.other@a.test"}],
		"password": fixtures::password(),
	});
	let patch = json!({
		"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
		"Operations": [{"op": "replace", "path": "password", "value": fixtures::password()}],
	});
	for (method, body) in [
		("PUT", Some(replace)),
		("PATCH", Some(patch.clone())),
		("DELETE", None),
	] {
		let path = "/scim/v2/Users/alice";
		let (status, answer) = request_with_body(&app, method, path, Some(scim_key()), body).await;
		assert_eq!(status, StatusCode::FORBIDDEN, "{method}: {answer}");
	}
	let after = world.store.dynamic("alice").expect("alice stays");
	assert_eq!(after.password_hash, before.password_hash);
	assert_eq!(after.addresses, before.addresses);
	let (status, _) = request(&app, "GET", "/scim/v2/Users/alice", Some(scim_key())).await;
	assert_eq!(status, StatusCode::OK, "reading is unchanged");
	let new = json!({"userName": "root", "active": true, "emails": [{"value": "root@a.test"}]});
	let (status, answer) =
		request_with_body(&app, "POST", "/scim/v2/Users", Some(scim_key()), Some(new)).await;
	assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
	assert!(world.store.dynamic("root").is_none());

	let bob = "/scim/v2/Users/bob";
	let (status, answer) =
		request_with_body(&app, "PATCH", bob, Some(scim_key()), Some(patch.clone())).await;
	assert_eq!(status, StatusCode::OK, "{answer}");
	let admin = "/scim/v2/Users/alice";
	let (status, answer) =
		request_with_body(&app, "PATCH", admin, Some(TOKEN.as_str()), Some(patch)).await;
	assert_eq!(status, StatusCode::OK, "{answer}");
}
