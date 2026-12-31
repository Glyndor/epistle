//! The accounts lock taken by another holder: a bound key's read answers `503`.

use axum::http::StatusCode;

use super::base::state_with_log;
use crate::api::router;
use crate::api::tests::base::{TOKEN, request};

#[tokio::test]
async fn a_bound_key_read_waiting_on_another_holder_of_the_accounts_answers_busy() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut key_store = crate::api::ApiKeyStore::open(dir.path()).expect("open key store");
	key_store
		.add(crate::api::api_keys::ApiKey {
			grants: Vec::new(),
			label: "alice-only".into(),
			hash: crate::api::api_keys::sha256_hash("alice-secret"),
			expires_at: None,
			ip_cidr: None,
			scopes: ["read", "write", "send", "scim"]
				.iter()
				.map(|scope| scope.to_string())
				.collect(),
			domains: Vec::new(),
			account: Some("alice".into()),
			auto_submitted: false,
			account_id: None,
		})
		.expect("add key");
	let state = state_with_log(dir.path());
	// Another holder keeps the accounts past the bounded wait of the read.
	let held = state.store().hold_accounts().expect("hold the accounts");
	let app = router(state.clone());
	let (status, body) = request(&app, "GET", "/api/v1/deliveries", Some("alice-secret")).await;
	drop(held);
	assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
	assert!(
		body.to_string()
			.to_lowercase()
			.contains("try again shortly"),
		"{body}"
	);
}

#[tokio::test]
async fn an_unrestricted_read_needs_no_hold_of_the_accounts() {
	let dir = tempfile::tempdir().expect("tempdir");
	super::base::write_records(dir.path(), &[sent_by("alice", "alice@example.org")]);
	let state = state_with_log(dir.path());
	let held = state.store().hold_accounts().expect("hold the accounts");
	let app = router(state.clone());
	let (status, body) = request(&app, "GET", "/api/v1/deliveries", Some(TOKEN.as_str())).await;
	drop(held);
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(body["entries"].as_array().map(Vec::len), Some(1), "{body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_account_filter_holds_when_the_account_goes_during_the_read() {
	let dir = tempfile::tempdir().expect("tempdir");
	super::base::write_records(
		dir.path(),
		&[
			sent_by("alice", "alice@example.org"),
			sent_by("carol", "carol@example.org"),
		],
	);
	let state = state_of_two_domains(dir.path());
	state
		.store()
		.add(crate::directory_store::DynamicAccount {
			name: "carol".to_string(),
			addresses: vec!["carol@example.org".to_string()],
			password_hash: "$argon2id$stub".to_string(),
			..crate::directory_store::DynamicAccount::default()
		})
		.expect("make carol");
	let mut keys = crate::api::ApiKeyStore::open(dir.path()).expect("open key store");
	keys.add(confined_key(
		"example-only",
		"example-secret",
		&["example.org"],
	))
	.expect("add key");
	drop(keys);
	state
		.api_keys()
		.reload_file(&dir.path().join("api_keys.toml"))
		.expect("load the key");
	let mut paused = crate::pause::hold("delivery_log_reach", &dir.path().to_string_lossy());
	let app = router(state.clone());
	let reading = tokio::spawn(async move {
		request(
			&app,
			"GET",
			"/api/v1/deliveries?account=carol",
			Some("example-secret"),
		)
		.await
	});
	assert!(paused.reached().await, "the read reached the pause");
	state.store().remove("carol").expect("remove carol");
	drop(paused);
	let (status, body) = reading.await.expect("the read task finishes");
	assert_eq!(status, StatusCode::OK, "{body}");
	let entries = body["entries"].as_array().expect("entries");
	assert_eq!(entries.len(), 1, "{body}");
	assert_eq!(entries[0]["account"], "carol", "{body}");
}

/// A key confined to `domains`, with the full read scope and no account name.
fn confined_key(label: &str, secret: &str, domains: &[&str]) -> crate::api::api_keys::ApiKey {
	crate::api::api_keys::ApiKey {
		grants: Vec::new(),
		label: label.into(),
		hash: crate::api::api_keys::sha256_hash(secret),
		expires_at: None,
		ip_cidr: None,
		scopes: ["read", "write", "send", "scim"]
			.iter()
			.map(|scope| scope.to_string())
			.collect(),
		domains: domains.iter().map(|domain| domain.to_string()).collect(),
		account: None,
		auto_submitted: false,
		account_id: None,
	}
}

/// A record of `account` sent from `from`, so a domain confinement reaches it.
fn sent_by(account: &str, from: &str) -> crate::storage::DeliveryRecord {
	let mut record = super::base::record(
		1_700_000_000,
		Some(account),
		"bob@elsewhere.example",
		crate::storage::DeliveryOutcome::Delivered,
	);
	record.from = from.into();
	record
}

/// Holds the accounts, starts a read with `secret`, waits until the read has
/// asked for the held lock, runs `change`, releases the lock and returns the
/// read's answer.
async fn read_across_a_change(
	dir: &std::path::Path,
	state: &crate::api::state::ApiState,
	secret: &'static str,
	change: impl FnOnce(),
) -> (StatusCode, serde_json::Value) {
	let lock = crate::storage::locked::lock_path(&dir.join("accounts.toml"));
	let held = state.store().hold_accounts().expect("hold the accounts");
	let app = router(state.clone());
	let reading =
		tokio::spawn(async move { request(&app, "GET", "/api/v1/deliveries", Some(secret)).await });
	let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
	while crate::storage::lock::refused::refused_attempts(&lock) == 0 {
		assert!(
			std::time::Instant::now() < until,
			"the read never asked for the lock"
		);
		tokio::time::sleep(std::time::Duration::from_millis(5)).await;
	}
	change();
	drop(held);
	tokio::time::timeout(std::time::Duration::from_secs(10), reading)
		.await
		.expect("the read answers before its timeout")
		.expect("the read task finishes")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_revoked_while_its_read_waits_for_the_accounts_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	super::base::write_records(
		dir.path(),
		&[
			sent_by("alice", "alice@example.org"),
			sent_by("bob", "bob@other.example"),
		],
	);
	let mut keys = crate::api::ApiKeyStore::open(dir.path()).expect("open key store");
	keys.add(confined_key(
		"example-only",
		"example-secret",
		&["example.org"],
	))
	.expect("add key");
	let state = state_with_log(dir.path());
	let (status, body) = read_across_a_change(dir.path(), &state, "example-secret", || {
		let mut keys = crate::api::ApiKeyStore::open(dir.path()).expect("key store");
		keys.remove("example-only").expect("revoke the key");
		drop(keys);
		state
			.api_keys()
			.reload_file(&dir.path().join("api_keys.toml"))
			.expect("reload the keys");
	})
	.await;
	assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
	assert!(body["entries"].is_null(), "{body}");
}

/// A state that keeps the delivery log and handles the two domains a key is
/// narrowed between.
fn state_of_two_domains(dir: &std::path::Path) -> crate::api::state::ApiState {
	let domains = vec!["example.org".to_string(), "other.example".to_string()];
	let store = std::sync::Arc::new(
		crate::directory_store::AccountStore::open(
			dir,
			domains.clone(),
			std::collections::HashMap::new(),
			Vec::new(),
		)
		.expect("open store"),
	);
	crate::api::state::ApiState::new(
		&crate::smtp::auth::tests::base::hash(crate::api::tests::base::TOKEN.as_str()),
		dir.to_path_buf(),
		domains,
		store,
		crate::storage::FsSpool::open(dir).expect("open spool"),
	)
	.with_delivery_log_days(crate::storage::DEFAULT_DELIVERY_LOG_DAYS)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_narrowed_while_its_read_waits_for_the_accounts_sees_only_its_new_reach() {
	let dir = tempfile::tempdir().expect("tempdir");
	super::base::write_records(
		dir.path(),
		&[
			sent_by("alice", "alice@example.org"),
			sent_by("bob", "bob@other.example"),
		],
	);
	let state = state_of_two_domains(dir.path());
	state
		.store()
		.add(crate::directory_store::DynamicAccount {
			name: "bob".to_string(),
			addresses: vec!["bob@other.example".to_string()],
			password_hash: "$argon2id$stub".to_string(),
			..crate::directory_store::DynamicAccount::default()
		})
		.expect("make bob");
	let mut keys = crate::api::ApiKeyStore::open(dir.path()).expect("open key store");
	keys.add(confined_key(
		"wide",
		"wide-secret",
		&["example.org", "other.example"],
	))
	.expect("add key");
	drop(keys);
	state
		.api_keys()
		.reload_file(&dir.path().join("api_keys.toml"))
		.expect("load the key");
	let (status, body) = read_across_a_change(dir.path(), &state, "wide-secret", || {
		let mut keys = crate::api::ApiKeyStore::open(dir.path()).expect("key store");
		keys.remove("wide").expect("narrow the key");
		keys.add(confined_key("wide", "wide-secret", &["other.example"]))
			.expect("add the narrower key");
		drop(keys);
		state
			.api_keys()
			.reload_file(&dir.path().join("api_keys.toml"))
			.expect("reload the keys");
	})
	.await;
	assert_eq!(status, StatusCode::OK, "{body}");
	let entries = body["entries"].as_array().expect("entries");
	assert_eq!(entries.len(), 1, "{body}");
	assert_eq!(entries[0]["account"], "bob", "{body}");
}
