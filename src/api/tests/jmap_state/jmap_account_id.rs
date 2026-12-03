//! `accountId` is the identifier of the account when it has one, and the name
//! when it has none. Both are taken back, so a client that stored the name
//! keeps working.
//!
//! The fixture has a static account `alice`, which holds no identifier (the
//! server gives one at its next start), and a dynamic account `bob`, which
//! was given one when it was created.

use super::base::{TOKEN, request, request_raw, request_with_body};
use super::router;
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt;

/// The app, and the identifier of `bob`.
fn app_with_ids(dir: &std::path::Path) -> (Router, String) {
	let alice = crate::config::Account {
		send: None,
		receive: None,
		display_name: None,
		name: "alice".to_string(),
		addresses: vec!["alice@example.org".to_string()],
		password_hash: Some("$argon2id$secret".to_string()),
		catch_all: Vec::new(),
		quota_bytes: None,
		forward: Vec::new(),
		forward_keep_local: true,
		allowed_protocols: None,
	};
	let store = std::sync::Arc::new(
		crate::directory_store::AccountStore::open(
			dir,
			vec!["example.org".to_string()],
			std::collections::HashMap::new(),
			vec![alice],
		)
		.expect("open store"),
	);
	store
		.add(crate::directory_store::DynamicAccount {
			name: "bob".to_string(),
			addresses: vec!["bob@example.org".to_string()],
			password_hash: "$argon2id$stub".to_string(),
			..crate::directory_store::DynamicAccount::default()
		})
		.expect("add bob");
	let id = store
		.account_id("bob")
		.expect("bob holds an identifier")
		.to_string();
	let state = crate::api::ApiState::new(
		&crate::smtp::auth::tests::base::hash(TOKEN.as_str()),
		dir.to_path_buf(),
		vec!["example.org".to_string()],
		store.clone(),
		crate::storage::FsSpool::open(dir).expect("open spool"),
	)
	.with_directory(store.handle());
	(router(state), id)
}

/// A name with the shape of an identifier, as an account made before such
/// names were refused has it.
const LEGACY: &str = "01890f3a-0000-7000-8000-000000000003";

/// The app over one account named `LEGACY`, and the identifier it holds.
fn app_with_legacy_name(dir: &std::path::Path) -> (Router, String) {
	let store = std::sync::Arc::new(
		crate::directory_store::AccountStore::open(
			dir,
			vec!["example.org".to_string()],
			std::collections::HashMap::new(),
			Vec::new(),
		)
		.expect("open store"),
	);
	store
		.add(crate::directory_store::DynamicAccount {
			name: LEGACY.to_string(),
			addresses: vec!["legacy@example.org".to_string()],
			password_hash: "$argon2id$stub".to_string(),
			..crate::directory_store::DynamicAccount::default()
		})
		.expect("add the account");
	let id = store
		.account_id(LEGACY)
		.expect("the account holds an identifier")
		.to_string();
	let state = crate::api::ApiState::new(
		&crate::smtp::auth::tests::base::hash(TOKEN.as_str()),
		dir.to_path_buf(),
		vec!["example.org".to_string()],
		store.clone(),
		crate::storage::FsSpool::open(dir).expect("open spool"),
	)
	.with_directory(store.handle());
	(router(state), id)
}

/// The first method response of a call of `method` on `account`.
async fn identity_get(app: &Router, account: &str) -> Value {
	let req = json!({ "methodCalls": [["Identity/get", {"accountId": account}, "c1"]] });
	let (status, body) =
		request_with_body(app, "POST", "/jmap/api", Some(TOKEN.as_str()), Some(req)).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	body["methodResponses"][0].clone()
}

#[tokio::test]
async fn the_session_announces_the_identifier_or_the_name() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, id) = app_with_ids(dir.path());
	let (status, body) = request(&app, "GET", "/jmap/session", Some(TOKEN.as_str())).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	let accounts = body["accounts"].as_object().expect("accounts object");
	assert!(accounts.contains_key(&id), "an account with an id: {body}");
	assert!(accounts.contains_key("alice"), "an account without: {body}");
	assert!(!accounts.contains_key("bob"), "the name of bob: {body}");
	assert_eq!(accounts[&id]["name"], "bob");
	assert_eq!(accounts["alice"]["name"], "alice");
	assert_eq!(
		body["downloadUrl"],
		"/jmap/download/{accountId}/{blobId}/{name}"
	);
	assert_eq!(body["uploadUrl"], "/jmap/upload/{accountId}");
}

#[tokio::test]
async fn the_primary_account_is_announced_as_the_session_names_it() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, _) = app_with_ids(dir.path());
	let (_, body) = request(&app, "GET", "/jmap/session", Some(TOKEN.as_str())).await;
	let primary = body["primaryAccounts"]["urn:ietf:params:jmap:core"]
		.as_str()
		.expect("primary account");
	assert!(
		body["accounts"]
			.as_object()
			.expect("accounts")
			.contains_key(primary),
		"{body}"
	);
}

#[tokio::test]
async fn a_method_takes_the_identifier_and_the_name_and_answers_with_the_identifier() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, id) = app_with_ids(dir.path());
	let by_id = identity_get(&app, &id).await;
	let by_name = identity_get(&app, "bob").await;
	assert_eq!(by_id[0], "Identity/get", "{by_id}");
	assert_eq!(by_id, by_name);
	assert_eq!(by_id[1]["accountId"], id.as_str());
	assert_eq!(by_id[1]["list"][0]["email"], "bob@example.org");
}

#[tokio::test]
async fn an_account_without_an_identifier_keeps_its_name() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, _) = app_with_ids(dir.path());
	let reply = identity_get(&app, "alice").await;
	assert_eq!(reply[0], "Identity/get", "{reply}");
	assert_eq!(reply[1]["accountId"], "alice");
	assert_eq!(reply[1]["list"][0]["email"], "alice@example.org");
}

#[tokio::test]
async fn an_identifier_no_account_holds_is_account_not_found() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, _) = app_with_ids(dir.path());
	let reply = identity_get(&app, &uuid::Uuid::now_v7().to_string()).await;
	assert_eq!(reply[0], "error", "{reply}");
	assert_eq!(reply[1]["type"], "accountNotFound");
}

#[tokio::test]
async fn a_back_reference_to_an_account_id_still_resolves() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, id) = app_with_ids(dir.path());
	let req = json!({ "methodCalls": [
		["Identity/get", {"accountId": id}, "first"],
		["Identity/get", {
			"#accountId": {"resultOf": "first", "name": "Identity/get", "path": "/accountId"},
		}, "second"],
	] });
	let (status, body) =
		request_with_body(&app, "POST", "/jmap/api", Some(TOKEN.as_str()), Some(req)).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(body["methodResponses"][1][0], "Identity/get", "{body}");
	assert_eq!(body["methodResponses"][1][1]["accountId"], id.as_str());
}

#[tokio::test]
async fn upload_and_download_take_the_identifier_and_the_name() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, id) = app_with_ids(dir.path());
	let upload = Request::builder()
		.method("POST")
		.uri(format!("/jmap/upload/{id}"))
		.header(header::AUTHORIZATION, format!("Bearer {}", TOKEN.as_str()))
		.header(header::CONTENT_TYPE, "text/plain")
		.body(Body::from("bob bytes"))
		.expect("request");
	let response = app.clone().oneshot(upload).await.expect("response");
	assert_eq!(response.status(), StatusCode::OK);
	let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
		.await
		.expect("body");
	let stored: Value = serde_json::from_slice(&bytes).expect("json");
	assert_eq!(stored["accountId"], id.as_str());
	let blob = stored["blobId"].as_str().expect("blobId");

	let token = Some(TOKEN.as_str());
	let by_id = request_raw(&app, &format!("/jmap/download/{id}/{blob}/f"), token).await;
	assert_eq!(by_id, (StatusCode::OK, b"bob bytes".to_vec()));
	let by_name = request_raw(&app, &format!("/jmap/download/bob/{blob}/f"), token).await;
	assert_eq!(by_name, (StatusCode::OK, b"bob bytes".to_vec()));
	let unknown = uuid::Uuid::now_v7();
	let (status, _) = request_raw(&app, &format!("/jmap/download/{unknown}/{blob}/f"), token).await;
	assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_name_shaped_like_an_identifier_is_found_by_its_name() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, id) = app_with_legacy_name(dir.path());
	assert_ne!(id, LEGACY, "the account holds an identifier of its own");
	let by_name = identity_get(&app, LEGACY).await;
	assert_eq!(by_name[0], "Identity/get", "{by_name}");
	assert_eq!(by_name[1]["accountId"], id.as_str());
	assert_eq!(by_name[1]["list"][0]["email"], "legacy@example.org");
	let by_id = identity_get(&app, &id).await;
	assert_eq!(by_id, by_name);
}
