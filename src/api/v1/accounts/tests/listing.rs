//! `GET /api/v1/accounts` answers `disabled` and `credentials_changed_at`
//! for each account it lists.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use axum::http::StatusCode;
use serde_json::Value;

use crate::api::api_keys::ApiKey;
use crate::api::state::ApiState;
use crate::directory_store::{AccountStore, DynamicAccount, NewPassword};
use crate::smtp::auth::cost::Argon2Cost;
use crate::smtp::auth::hash_password_with_cost;
use crate::test_support::accounts;

const READER: &str = "accounts-reader-secret";
const PASSWORD: &str = "another long enough password 2";

fn reader(domains: &[&str]) -> ApiKey {
	ApiKey {
		label: "reader".to_string(),
		hash: crate::api::api_keys::sha256_hash(READER),
		expires_at: None,
		ip_cidr: None,
		scopes: vec!["manage:read".to_string()],
		grants: Vec::new(),
		domains: domains.iter().map(|domain| (*domain).to_string()).collect(),
		account: None,
		auto_submitted: false,
		account_id: None,
	}
}

/// A store on `dir` holding `bob` at `a.test` and `carol` at `b.test`.
fn store(dir: &Path) -> Arc<AccountStore> {
	let store = AccountStore::open(
		dir,
		vec!["a.test".to_string(), "b.test".to_string()],
		HashMap::new(),
		Vec::new(),
	)
	.expect("store");
	for (name, address) in [("bob", "bob@a.test"), ("carol", "carol@b.test")] {
		store
			.add(DynamicAccount {
				name: name.to_string(),
				addresses: vec![address.to_string()],
				password_hash: crate::smtp::auth::tests::base::hash("a long enough password 1"),
				..DynamicAccount::default()
			})
			.expect("add account");
	}
	Arc::new(store)
}

/// A state over `store`, with `keys` in the key file and the key set.
fn state(dir: &Path, store: Arc<AccountStore>, keys: Vec<ApiKey>) -> ApiState {
	let mut key_store = crate::api::ApiKeyStore::open(dir).expect("key store");
	for key in keys {
		key_store.add(key).expect("add key");
	}
	drop(key_store);
	let keyset = Arc::new(crate::api::ApiKeySet::open(dir).expect("key set"));
	ApiState::new(
		&crate::smtp::auth::tests::base::hash(crate::api::tests::base::TOKEN.as_str()),
		dir.to_path_buf(),
		vec!["a.test".to_string(), "b.test".to_string()],
		store.clone(),
		crate::storage::FsSpool::open(dir).expect("spool"),
	)
	.with_directory(store.handle())
	.with_api_keys(keyset)
}

async fn list(state: ApiState, token: &str) -> (StatusCode, Value) {
	let app = crate::api::router(state);
	crate::api::tests::base::request(&app, "GET", "/api/v1/accounts", Some(token)).await
}

fn entry<'a>(body: &'a Value, name: &str) -> &'a Value {
	body["accounts"]
		.as_array()
		.expect("accounts")
		.iter()
		.find(|account| account["name"] == name)
		.unwrap_or_else(|| panic!("{name} is not listed: {body}"))
}

#[tokio::test]
async fn a_disabled_account_is_listed_as_disabled() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store(dir.path());
	accounts::disable(&store, "bob");
	let (status, body) = list(
		state(dir.path(), store, Vec::new()),
		crate::api::tests::base::TOKEN.as_str(),
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(entry(&body, "bob")["disabled"], true, "{body}");
	assert_eq!(entry(&body, "carol")["disabled"], false, "{body}");
}

#[tokio::test]
async fn a_password_change_sets_credentials_changed_at() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store(dir.path());
	let token = crate::api::tests::base::TOKEN.as_str();
	let (_, before) = list(state(dir.path(), store.clone(), Vec::new()), token).await;
	let created = entry(&before, "bob")["credentials_changed_at"]
		.as_str()
		.unwrap_or_else(|| panic!("no date at creation: {before}"))
		.to_owned();
	// The date has whole-second resolution: wait past the next second.
	tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
	store
		.set_password_hash("bob", crate::smtp::auth::tests::base::hash(PASSWORD), None)
		.expect("set password");
	let (status, after) = list(state(dir.path(), store, Vec::new()), token).await;
	assert_eq!(status, StatusCode::OK, "{after}");
	let changed = entry(&after, "bob")["credentials_changed_at"]
		.as_str()
		.unwrap_or_else(|| panic!("no date: {after}"));
	assert!(changed.ends_with('Z') && changed.contains('T'), "{changed}");
	assert!(changed > created.as_str(), "{created} -> {changed}");
	assert_eq!(
		entry(&after, "carol")["credentials_changed_at"],
		entry(&before, "carol")["credentials_changed_at"],
		"{after}"
	);
}

#[tokio::test]
async fn a_configured_account_answers_null() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = crate::api::tests::base::test_state(dir.path(), 0);
	let (status, body) = list(state, crate::api::tests::base::TOKEN.as_str()).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert!(
		entry(&body, "alice")["credentials_changed_at"].is_null(),
		"{body}"
	);
	assert_eq!(entry(&body, "alice")["disabled"], false, "{body}");
}

#[tokio::test]
async fn a_confined_key_sees_the_fields_only_of_its_own_accounts() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store(dir.path());
	accounts::disable(&store, "carol");
	let keys = vec![reader(&["a.test"])];
	let (status, body) = list(state(dir.path(), store, keys), READER).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(entry(&body, "bob")["disabled"], false, "{body}");
	let listed = body["accounts"].as_array().expect("accounts");
	assert!(
		listed.iter().all(|account| account["name"] != "carol"),
		"{body}"
	);
}

/// The dynamic rows are read once, before the views: a replacement that lands
/// between the two readings is never listed with the metadata of the row it replaced.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replacement_between_the_readings_is_not_mixed() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store(dir.path());
	accounts::disable(&store, "bob");
	let mut paused =
		crate::pause::hold("accounts_listing_snapshots", &dir.path().to_string_lossy());
	let token = crate::api::tests::base::TOKEN.as_str().to_string();
	let listing = state(dir.path(), store.clone(), Vec::new());
	let call = tokio::spawn(async move { list(listing, &token).await });
	assert!(paused.reached().await, "the listing reached the pause");
	store.remove("bob").expect("remove bob");
	store
		.add(DynamicAccount {
			name: "bob".to_string(),
			addresses: vec!["bob@b.test".to_string()],
			password_hash: crate::smtp::auth::tests::base::hash("a long enough password 1"),
			..DynamicAccount::default()
		})
		.expect("add bob again");
	drop(paused);
	let (status, body) = call.await.expect("joined");
	assert_eq!(status, StatusCode::OK, "{body}");
	let bob = entry(&body, "bob");
	let pair = (bob["addresses"].clone(), bob["disabled"].clone());
	assert!(
		pair == (serde_json::json!(["bob@a.test"]), serde_json::json!(true))
			|| pair == (serde_json::json!(["bob@b.test"]), serde_json::json!(false)),
		"the listing mixed two readings: {body}"
	);
}

/// An account added and disabled after the rows were read is not listed as enabled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_account_added_after_the_readings_is_not_listed_as_enabled() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store(dir.path());
	let mut paused =
		crate::pause::hold("accounts_listing_snapshots", &dir.path().to_string_lossy());
	let token = crate::api::tests::base::TOKEN.as_str().to_string();
	let listing = state(dir.path(), store.clone(), Vec::new());
	let call = tokio::spawn(async move { list(listing, &token).await });
	assert!(paused.reached().await, "the listing reached the pause");
	store
		.add(DynamicAccount {
			name: "dana".to_string(),
			addresses: vec!["dana@a.test".to_string()],
			password_hash: crate::smtp::auth::tests::base::hash("a long enough password 1"),
			..DynamicAccount::default()
		})
		.expect("add dana");
	accounts::disable(&store, "dana");
	drop(paused);
	let (status, body) = call.await.expect("joined");
	assert_eq!(status, StatusCode::OK, "{body}");
	let listed = body["accounts"]
		.as_array()
		.expect("accounts")
		.iter()
		.find(|account| account["name"] == "dana");
	assert!(
		listed.is_none_or(|account| account["disabled"] == true),
		"{body}"
	);
}

#[tokio::test]
async fn replacing_the_record_keeps_the_date_and_a_new_password_moves_it() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store(dir.path());
	let token = crate::api::tests::base::TOKEN.as_str();
	let (_, before) = list(state(dir.path(), store.clone(), Vec::new()), token).await;
	let created = entry(&before, "bob")["credentials_changed_at"]
		.as_str()
		.unwrap_or_else(|| panic!("no date at creation: {before}"))
		.to_owned();
	// The date has whole-second resolution: wait past the next second.
	tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
	let replacement = || DynamicAccount {
		name: "bob".to_string(),
		addresses: vec!["robert@a.test".to_string()],
		display_name: Some("Robert".to_string()),
		allowed_protocols: Some(vec![crate::config::Protocol::Api]),
		..DynamicAccount::default()
	};
	store
		.replace_account("bob", replacement(), None)
		.expect("replace bob");
	let (_, kept) = list(state(dir.path(), store.clone(), Vec::new()), token).await;
	let bob = entry(&kept, "bob");
	assert_eq!(bob["display_name"], "Robert", "{kept}");
	assert_eq!(
		bob["addresses"],
		serde_json::json!(["robert@a.test"]),
		"{kept}"
	);
	assert_eq!(bob["credentials_changed_at"], created.as_str(), "{kept}");
	let new_password = NewPassword {
		hash: crate::smtp::auth::tests::base::hash(PASSWORD),
		scram: None,
	};
	store
		.replace_account("bob", replacement(), Some(new_password))
		.expect("replace bob and its password");
	let (status, after) = list(state(dir.path(), store, Vec::new()), token).await;
	assert_eq!(status, StatusCode::OK, "{after}");
	let changed = entry(&after, "bob")["credentials_changed_at"]
		.as_str()
		.unwrap_or_else(|| panic!("no date: {after}"));
	assert!(changed > created.as_str(), "{created} -> {changed}");
}

#[tokio::test]
async fn a_forced_reset_moves_the_date() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = store(dir.path());
	let token = crate::api::tests::base::TOKEN.as_str();
	let (_, before) = list(state(dir.path(), store.clone(), Vec::new()), token).await;
	let created = entry(&before, "bob")["credentials_changed_at"]
		.as_str()
		.unwrap_or_else(|| panic!("no date at creation: {before}"))
		.to_owned();
	// The date has whole-second resolution: wait past the next second.
	tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
	accounts::reset(&store, "bob");
	let (status, after) = list(state(dir.path(), store, Vec::new()), token).await;
	assert_eq!(status, StatusCode::OK, "{after}");
	let changed = entry(&after, "bob")["credentials_changed_at"]
		.as_str()
		.unwrap_or_else(|| panic!("no date: {after}"));
	assert!(changed > created.as_str(), "{created} -> {changed}");
}

#[tokio::test]
async fn a_rehash_of_the_same_password_keeps_the_date() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = AccountStore::open(
		dir.path(),
		vec!["a.test".to_string()],
		HashMap::new(),
		Vec::new(),
	)
	.expect("store")
	.into_shared();
	let cost = |memory_kib, iterations| Argon2Cost {
		memory_kib,
		iterations,
		parallelism: 1,
	};
	let salt = crate::smtp::auth::fresh_salt().expect("salt");
	let old = hash_password_with_cost(PASSWORD, cost(19_456, 2), &salt).expect("hash");
	store
		.add(DynamicAccount {
			name: "bob".to_string(),
			addresses: vec!["bob@a.test".to_string()],
			password_hash: old.clone(),
			..DynamicAccount::default()
		})
		.expect("add bob");
	let token = crate::api::tests::base::TOKEN.as_str();
	let (_, before) = list(state(dir.path(), store.clone(), Vec::new()), token).await;
	let created = entry(&before, "bob")["credentials_changed_at"].clone();
	assert!(created.is_string(), "{before}");
	// The date has whole-second resolution: wait past the next second.
	tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
	let signed_in = crate::smtp::auth::cost::scoped(cost(32_768, 3), || {
		store.handle().current().authenticate_with_ip(
			"bob",
			PASSWORD,
			None,
			crate::config::Protocol::Imap,
		)
	});
	assert!(signed_in.is_some(), "bob signs in");
	let stored = store.dynamic_account("bob").expect("bob").password_hash;
	assert_ne!(stored, old, "the sign-in rewrote the hash");
	let (status, after) = list(state(dir.path(), store, Vec::new()), token).await;
	assert_eq!(status, StatusCode::OK, "{after}");
	assert_eq!(
		entry(&after, "bob")["credentials_changed_at"],
		created,
		"{after}"
	);
}
