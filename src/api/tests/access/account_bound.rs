//! An API key bound to one account reaches JMAP and `/api/v1/send` only; the
//! administrative routes refuse it with a 403 instead of treating it like an
//! unconfined key.

use super::base::{request, request_with_body, test_state};
use super::*;
use axum::http::StatusCode;

fn store_key(dir: &std::path::Path, label: &str, secret: &str, account: Option<&str>) {
	let mut key_store = crate::api::ApiKeyStore::open(dir).expect("open key store");
	key_store
		.add(crate::api::api_keys::ApiKey {
			grants: Vec::new(),
			label: label.to_string(),
			hash: crate::api::api_keys::sha256_hash(secret),
			expires_at: None,
			ip_cidr: None,
			scopes: ["read", "write", "send", "scim"]
				.iter()
				.map(|scope| scope.to_string())
				.collect(),
			domains: Vec::new(),
			account: account.map(str::to_string),
			auto_submitted: false,
			account_id: None,
		})
		.expect("add key");
}

#[tokio::test]
async fn account_bound_key_is_refused_on_administrative_routes() {
	let dir = tempfile::tempdir().expect("tempdir");
	store_key(dir.path(), "alice-only", "alice-secret", Some("alice"));
	let app = router(test_state(dir.path(), 0));
	for (method, path) in [
		("GET", "/api/v1/status"),
		("GET", "/api/v1/accounts"),
		("GET", "/api/v1/domains"),
		("GET", "/api/v1/domains/example.org"),
		("GET", "/api/v1/queue"),
		("GET", "/scim/v2/Users"),
	] {
		let (status, body) = request(&app, method, path, Some("alice-secret")).await;
		assert_eq!(
			status,
			StatusCode::FORBIDDEN,
			"{method} {path}: an account-bound key must not reach an administrative route"
		);
		assert_eq!(
			body["error"]["code"], "forbidden",
			"{method} {path}: the refusal comes from the account-bound gate"
		);
	}
}

#[tokio::test]
async fn account_bound_key_still_reaches_jmap() {
	let dir = tempfile::tempdir().expect("tempdir");
	store_key(dir.path(), "alice-only", "alice-secret", Some("alice"));
	let app = router(test_state(dir.path(), 0));
	let (status, _) = request(&app, "GET", "/jmap/session", Some("alice-secret")).await;
	assert_eq!(
		status,
		StatusCode::OK,
		"JMAP is the surface an account-bound key is for"
	);
}

#[tokio::test]
async fn an_account_bound_key_can_add_inside_its_account() {
	let dir = tempfile::tempdir().expect("tempdir");
	store_key(dir.path(), "alice-only", "alice-secret", Some("alice"));
	let app = router(test_state(dir.path(), 0));
	let post = |path: &'static str| {
		request_with_body(
			&app,
			"POST",
			path,
			Some("alice-secret"),
			Some(serde_json::json!({"address": "bob@example.net"})),
		)
	};

	let (status, body) = post("/api/v1/suppression?account=alice").await;
	assert_eq!(status, StatusCode::OK);
	assert_eq!(body["suppressed"], "bob@example.net");
	let list = crate::queue::SuppressionList::open(dir.path()).expect("open");
	assert_eq!(list.list_for("alice"), ["bob@example.net"]);
	assert_eq!(list.list_for("alice@example.org"), ["bob@example.net"]);
	assert!(list.list().is_empty());

	let (status, body) = post("/api/v1/suppression").await;
	assert_eq!(
		status,
		StatusCode::FORBIDDEN,
		"no global list for a bound key"
	);
	assert_eq!(body["error"]["code"], "forbidden");
	let (status, _) = post("/api/v1/suppression?account=carol").await;
	assert_eq!(status, StatusCode::NOT_FOUND);
	let list = crate::queue::SuppressionList::open(dir.path()).expect("open");
	assert!(list.list().is_empty());
	assert!(list.list_for("carol").is_empty());
}

#[tokio::test]
async fn unbound_key_keeps_its_administrative_reach() {
	let dir = tempfile::tempdir().expect("tempdir");
	store_key(dir.path(), "admin-key", "admin-secret", None);
	let app = router(test_state(dir.path(), 0));
	let (status, _) = request(&app, "GET", "/api/v1/status", Some("admin-secret")).await;
	assert_eq!(
		status,
		StatusCode::OK,
		"a key without `account` is not confined"
	);
}

#[test]
fn account_bound_key_reaches_only_its_own_account() {
	let key = crate::api::api_keys::ApiKey {
		grants: Vec::new(),
		label: "alice-only".to_string(),
		hash: crate::api::api_keys::sha256_hash("x"),
		expires_at: None,
		ip_cidr: None,
		scopes: vec!["read".to_string()],
		domains: Vec::new(),
		account: Some("alice".to_string()),
		auto_submitted: false,
		account_id: None,
	};
	let principal = crate::api::Principal::of_key(&key, None);
	assert!(
		principal.admits_account("alice", &["alice@example.org".to_string()]),
		"an account-bound key reaches the account it is bound to"
	);
	assert!(
		!principal.admits_account("bob", &["bob@example.org".to_string()]),
		"an account-bound key must not read as server-wide"
	);
}

#[test]
fn account_scoped_paths_are_exactly_jmap_and_send() {
	for path in [
		"/api/v1/send",
		"/api/v1/suppression",
		"/api/v1/suppression/bob%40example.net",
		"/.well-known/jmap",
		"/jmap/session",
		"/jmap/api",
	] {
		assert!(account_bound::path_is_account_scoped(path), "{path}");
	}
	for path in [
		"/api/v1/sendx",
		"/api/v1/suppressionx",
		"/api/v1/accounts",
		"/jmapx",
		"/scim/v2/Users",
	] {
		assert!(!account_bound::path_is_account_scoped(path), "{path}");
	}
}

#[allow(unused_imports)]
use super::super::account_bound;
