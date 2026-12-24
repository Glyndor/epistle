//! The REST account endpoints carry the display name: set on create,
//! changed or cleared with `PUT /api/v1/accounts/{name}/display_name`,
//! listed as given, refused with a line break.

use super::base::{TOKEN, request, request_with_body, test_state};
use super::*;
use axum::http::StatusCode;

fn listed(body: &serde_json::Value, name: &str) -> serde_json::Value {
	body["accounts"]
		.as_array()
		.expect("accounts")
		.iter()
		.find(|account| account["name"] == name)
		.expect("listed")["display_name"]
		.clone()
}

async fn put(app: &Router, value: &str) -> (StatusCode, serde_json::Value) {
	let body = serde_json::json!({ "display_name": value });
	request_with_body(
		app,
		"PUT",
		"/api/v1/accounts/bob/display_name",
		Some(TOKEN.as_str()),
		Some(body),
	)
	.await
}

#[tokio::test]
async fn create_set_list_and_clear_a_display_name() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = router(test_state(dir.path(), 0));
	let create = serde_json::json!({
		"name": "bob",
		"addresses": ["bob@example.org"],
		"password": "Correct-Horse-Battery-9",
		"display_name": "Bob MÜLLER",
	});
	let (status, body) = request_with_body(
		&app,
		"POST",
		"/api/v1/accounts",
		Some(TOKEN.as_str()),
		Some(create),
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{body}");
	let (_, body) = request(&app, "GET", "/api/v1/accounts", Some(TOKEN.as_str())).await;
	assert_eq!(listed(&body, "bob"), "Bob MÜLLER");
	assert_eq!(listed(&body, "alice"), serde_json::Value::Null);

	let (status, body) = put(&app, " Robert Müller ").await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(body["display_name"], "Robert Müller");
	let (_, body) = request(&app, "GET", "/api/v1/accounts", Some(TOKEN.as_str())).await;
	assert_eq!(listed(&body, "bob"), "Robert Müller");

	let (status, body) = put(&app, "").await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(body["display_name"], serde_json::Value::Null);

	let (status, body) = put(&app, "Bob\r\nBcc: x@example.net").await;
	assert_eq!(status, StatusCode::BAD_REQUEST);
	assert_eq!(
		body["error"]["message"],
		"the display name must not contain control characters or line breaks"
	);
}

async fn create_bob(app: &Router, display_name: &str) {
	let create = serde_json::json!({
		"name": "bob",
		"addresses": ["bob@example.org"],
		"password": "Correct-Horse-Battery-9",
		"display_name": display_name,
	});
	let (status, body) = request_with_body(
		app,
		"POST",
		"/api/v1/accounts",
		Some(TOKEN.as_str()),
		Some(create),
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{body}");
}

async fn identity_name(app: &Router, account: &str) -> serde_json::Value {
	let req = serde_json::json!({
		"using": ["urn:ietf:params:jmap:submission"],
		"methodCalls": [["Identity/get", {"accountId": account}, "c1"]],
	});
	let (status, body) =
		request_with_body(app, "POST", "/jmap/api", Some(TOKEN.as_str()), Some(req)).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	body["methodResponses"][0][1]["list"][0]["name"].clone()
}

#[tokio::test]
async fn jmap_identity_name_is_the_display_name_or_empty() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = router(test_state(dir.path(), 0));
	create_bob(&app, "Bob MÜLLER").await;
	assert_eq!(identity_name(&app, "bob").await, "Bob MÜLLER");
	assert_eq!(
		identity_name(&app, "alice").await,
		"",
		"no display name: empty, never the account identifier"
	);
}

/// Send one message and return its `From:` header line.
async fn sent_from(dir: &std::path::Path, app: &Router, request: serde_json::Value) -> String {
	let (status, body) = request_with_body(
		app,
		"POST",
		"/api/v1/send",
		Some(TOKEN.as_str()),
		Some(request),
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{body}");
	let id = body["queued"]
		.as_str()
		.expect("queued")
		.parse()
		.expect("uuid");
	let spool = crate::storage::FsSpool::open(dir).expect("spool");
	let data = String::from_utf8(spool.load(id).expect("load").data).expect("utf8");
	data.lines()
		.find(|line| line.starts_with("From: "))
		.expect("From header")
		.to_string()
}

#[tokio::test]
async fn send_uses_the_display_name_in_from_unless_the_request_gives_one() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = router(test_state(dir.path(), 0));
	create_bob(&app, "Bob MÜLLER").await;
	let send = |from: &str, from_name: Option<&str>| {
		let mut request = serde_json::json!({
			"from": from, "to": ["x@elsewhere.example"], "subject": "s", "text": "t",
		});
		if let Some(name) = from_name {
			request["from_name"] = serde_json::json!(name);
		}
		request
	};
	assert_eq!(
		sent_from(dir.path(), &app, send("bob@example.org", None)).await,
		"From: =?UTF-8?B?Qm9iIE3DnExMRVI=?= <bob@example.org>"
	);
	assert_eq!(
		sent_from(
			dir.path(),
			&app,
			send("bob@example.org", Some("Ops \"Desk\""))
		)
		.await,
		"From: \"Ops \\\"Desk\\\"\" <bob@example.org>"
	);
	assert_eq!(
		sent_from(dir.path(), &app, send("alice@example.org", None)).await,
		"From: alice@example.org"
	);
	let (status, body) = request_with_body(
		&app,
		"POST",
		"/api/v1/send",
		Some(TOKEN.as_str()),
		Some(send("bob@example.org", Some("Ops\r\nBcc: y@example.net"))),
	)
	.await;
	assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

/// Keys for the administrator tests: confined to `a.example`, confined to
/// `b.example`, and unconfined.
pub(super) const OF_A: &str = "display-name-key-of-a";
pub(super) const OF_B: &str = "display-name-key-of-b";
pub(super) const WRITER: &str = "display-name-key-writer";

fn key(label: &str, secret: &str, domains: &[&str]) -> crate::api::api_keys::ApiKey {
	crate::api::api_keys::ApiKey {
		label: label.to_string(),
		hash: crate::api::api_keys::sha256_hash(secret),
		expires_at: None,
		ip_cidr: None,
		scopes: vec!["manage:write".to_string()],
		grants: Vec::new(),
		domains: domains.iter().map(|domain| (*domain).to_string()).collect(),
		account: None,
		auto_submitted: false,
		account_id: None,
	}
}

/// `alice`, an administrator, and `carol`, not one, both in `a.example`; `bob`
/// in `b.example`.
pub(super) fn admin_app(
	dir: &std::path::Path,
) -> (Router, std::sync::Arc<crate::directory_store::AccountStore>) {
	let domains = vec!["a.example".to_string(), "b.example".to_string()];
	let store = std::sync::Arc::new(
		crate::directory_store::AccountStore::open(
			dir,
			domains.clone(),
			std::collections::HashMap::new(),
			Vec::new(),
		)
		.expect("store"),
	);
	for (name, address) in [
		("alice", "alice@a.example"),
		("carol", "carol@a.example"),
		("bob", "bob@b.example"),
	] {
		store
			.add(crate::directory_store::DynamicAccount {
				name: name.to_string(),
				addresses: vec![address.to_string()],
				password_hash: crate::smtp::auth::tests::base::hash("a long enough password 1"),
				..crate::directory_store::DynamicAccount::default()
			})
			.expect("add account");
	}
	let mut keys = crate::api::ApiKeyStore::open(dir).expect("key store");
	keys.add(key("of-a", OF_A, &["a.example"])).expect("add");
	keys.add(key("of-b", OF_B, &["b.example"])).expect("add");
	keys.add(key("writer", WRITER, &[])).expect("add");
	drop(keys);
	let keyset = std::sync::Arc::new(crate::api::ApiKeySet::open(dir).expect("key set"));
	let state = ApiState::new(
		&crate::smtp::auth::tests::base::hash(TOKEN.as_str()),
		dir.to_path_buf(),
		domains,
		store.clone(),
		crate::storage::FsSpool::open(dir).expect("spool"),
	)
	.with_directory(store.handle())
	.with_api_keys(keyset)
	.with_admins(vec!["alice".to_string()]);
	(router(state), store)
}

async fn name_as(
	app: &Router,
	bearer: &str,
	account: &str,
	value: &str,
) -> (StatusCode, serde_json::Value) {
	request_with_body(
		app,
		"PUT",
		&format!("/api/v1/accounts/{account}/display_name"),
		Some(bearer),
		Some(serde_json::json!({ "display_name": value })),
	)
	.await
}

#[tokio::test]
async fn a_confined_key_does_not_name_an_administrator_account() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, store) = admin_app(dir.path());
	let (status, body) = name_as(&app, OF_A, "alice", "Alice").await;
	assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
	assert_eq!(store.display_name("alice"), None);
}

#[tokio::test]
async fn an_unconfined_key_names_an_administrator_account() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, store) = admin_app(dir.path());
	let (status, body) = name_as(&app, WRITER, "alice", "Alice").await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(store.display_name("alice").as_deref(), Some("Alice"));
}

#[tokio::test]
async fn a_confined_key_names_an_active_account_that_is_not_an_administrator() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, store) = admin_app(dir.path());
	let (status, body) = name_as(&app, OF_A, "carol", "Carol").await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(store.display_name("carol").as_deref(), Some("Carol"));
}

#[tokio::test]
async fn a_confined_key_of_another_domain_gets_not_found_not_forbidden() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, store) = admin_app(dir.path());
	let (status, body) = name_as(&app, OF_B, "alice", "Alice").await;
	assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
	let (status, body) = name_as(&app, OF_A, "bob", "Bob").await;
	assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
	assert_eq!(store.display_name("alice"), None);
	assert_eq!(store.display_name("bob"), None);
}
