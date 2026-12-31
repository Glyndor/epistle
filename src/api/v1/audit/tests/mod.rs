//! The audit route with each kind of key, with the log off, and over the
//! events the server's own routes write.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
use serde_json::{Value, json};
use tokio::sync::Semaphore;

use crate::api::api_keys::Scope;
use crate::api::state::{ApiState, MatchedAuth};
use crate::api::tests::base::{TOKEN, request, request_with_body};
use crate::api::{ApiKey, ApiKeyStore, router};
use crate::directory_store::AccountStore;
use crate::storage::FsSpool;
use crate::storage::audit_log::{AuditLog, Request, scoped};
use crate::storage::delivery_log::now_epoch;

mod from_the_command;
mod live_accounts;
mod reach;
mod removals;
mod reputation;
mod snapshot;

/// `audit:read`, no confinement.
const AUDITOR: &str = "audit-auditor-secret";
/// `credentials`, no confinement.
const DESK: &str = "audit-desk-secret";
/// `audit:read`, confined to the domain of `alice`.
const CONFINED: &str = "audit-confined-secret";
/// `audit:read`, confined to the two other domains of a tenant.
const TENANT: &str = "audit-tenant-secret";
/// `manage:read` and `manage:write`.
const MANAGER: &str = "audit-manager-secret";
/// The names 0.14.0 used.
const OLD: &str = "audit-old-secret";
/// No scope declared: every scope that came with such keys.
const LEGACY: &str = "audit-legacy-secret";
/// `mail:read`, bound to the account `alice`.
const BOUND: &str = "audit-bound-secret";

struct World {
	_dir: tempfile::TempDir,
	data: PathBuf,
	app: Router,
	/// The pseudonym the log holds for the account `alice`.
	alice: String,
	state: ApiState,
}

fn key(label: &str, secret: &str, scopes: &[&str], domains: &[&str]) -> ApiKey {
	ApiKey {
		label: label.to_string(),
		hash: crate::api::api_keys::sha256_hash(secret),
		expires_at: None,
		ip_cidr: None,
		scopes: scopes.iter().map(|scope| (*scope).to_string()).collect(),
		grants: Vec::new(),
		domains: domains.iter().map(|domain| (*domain).to_string()).collect(),
		account: None,
		auto_submitted: false,
		account_id: None,
	}
}

/// The account store of a test with `alice` as a dynamic account: the
/// directory refuses to change the addresses of a configured account, and the
/// identifier of alice is what the seeded events are named by.
fn alice_store(data: &std::path::Path) -> Arc<AccountStore> {
	let store = Arc::new(
		AccountStore::open(
			data,
			vec!["example.org".to_string(), "other.example.org".to_string()],
			std::collections::HashMap::new(),
			Vec::new(),
		)
		.expect("open store"),
	);
	crate::test_support::accounts::add(&store, "alice");
	store
}

/// The state over `store`. It reads the key file when it is built, so it is
/// built after the keys are written.
fn state_over(data: &std::path::Path, store: Arc<AccountStore>) -> ApiState {
	let domains = vec!["example.org".to_string()];
	ApiState::new(
		&crate::smtp::auth::tests::base::hash(TOKEN.as_str()),
		data.to_path_buf(),
		domains,
		store.clone(),
		FsSpool::open(data).expect("open spool"),
	)
	.with_directory(store.handle())
}

fn world(keep_days: u32) -> World {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().canonicalize().expect("canonical");
	// The account comes first: a key bound to a name that has no account yet
	// is data of an account that is gone, and the name could not be taken.
	let store = alice_store(&data);
	let mut keys = ApiKeyStore::open(&data).expect("key store");
	let mut bound = key("bound", BOUND, &["mail:read"], &[]);
	bound.account = Some("alice".to_string());
	for one in [
		key("auditor", AUDITOR, &["audit:read"], &[]),
		key("confined", CONFINED, &["audit:read"], &["example.org"]),
		key(
			"tenant",
			TENANT,
			&["audit:read"],
			&["shared.example.org", "other.example.org"],
		),
		key("manager", MANAGER, &["manage:read", "manage:write"], &[]),
		key("old", OLD, &["read", "write"], &[]),
		key("desk", DESK, &["credentials"], &[]),
		bound,
	] {
		keys.add(one).expect("add key");
	}
	drop(keys);
	// A key with no scope is one an earlier release wrote: the store takes
	// none today.
	let file = data.join("api_keys.toml");
	let mut text = std::fs::read_to_string(&file).expect("read");
	text.push_str(&format!(
		"\n[[keys]]\nlabel = \"legacy\"\nhash = \"{}\"\n",
		crate::api::api_keys::sha256_hash(LEGACY)
	));
	std::fs::write(&file, text).expect("write");
	let state = state_over(&data, store).with_audit_keep_days(keep_days);
	let alice = {
		let held = state.store().hold_accounts().expect("hold");
		crate::log_id::of(&held.id_of("alice").expect("alice has an id"))
	};
	let app = router(state.clone());
	World {
		_dir: dir,
		data,
		app,
		alice,
		state,
	}
}

/// One event of each shape a confined key has to be told apart.
fn seed(world: &World) {
	let log = AuditLog::new(&world.data);
	let alice = world.alice.clone();
	for (event, fields) in [
		("account.disabled", vec![("account", json!(alice))]),
		("domain.added", vec![("domain", json!("example.org"))]),
		(
			"domain.removed",
			vec![("domain", json!("other.example.org"))],
		),
		("ban.added", vec![("subject", json!("192.0.2.1"))]),
	] {
		log.append(now_epoch(), event, &fields).expect("append");
	}
}

fn names(body: &Value) -> Vec<&str> {
	body["events"]
		.as_array()
		.expect("events")
		.iter()
		.map(|event| event["event"].as_str().expect("event"))
		.collect()
}

#[tokio::test]
async fn each_kind_of_key_sees_the_audit_events_it_reaches() {
	let world = world(30);
	seed(&world);
	let all = [
		"ban.added",
		"domain.removed",
		"domain.added",
		"account.disabled",
	];
	for (token, expected) in [
		(TOKEN.as_str(), &all[..]),
		(AUDITOR, &all[..]),
		(CONFINED, &["domain.added", "account.disabled"][..]),
		(TENANT, &["domain.removed"][..]),
	] {
		let (status, body) = request(&world.app, "GET", "/api/v1/audit", Some(token)).await;
		assert_eq!(status, StatusCode::OK, "{body}");
		assert_eq!(names(&body), expected);
		assert_eq!(body["kept"], true);
		assert_eq!(body["skipped"], 0);
	}
	for token in [MANAGER, OLD, LEGACY, BOUND] {
		let (status, body) = request(&world.app, "GET", "/api/v1/audit", Some(token)).await;
		assert_eq!(status, StatusCode::FORBIDDEN, "{token}: {body}");
	}
}

#[tokio::test]
async fn a_log_that_is_not_kept_answers_empty_and_says_so() {
	let world = world(0);
	seed(&world);
	let (status, body) = request(&world.app, "GET", "/api/v1/audit", Some(AUDITOR)).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(body, json!({ "events": [], "skipped": 0, "kept": false }));
}

#[tokio::test]
async fn a_period_or_a_cursor_that_is_not_one_is_refused_by_the_route() {
	let world = world(30);
	for query in [
		"from=2026-03-11&to=2026-03-10",
		"from=1970-01-01",
		"to=soon",
		"cursor=20260310-1-org",
		"limit=0",
	] {
		let path = format!("/api/v1/audit?{query}");
		let (status, body) = request(&world.app, "GET", &path, Some(AUDITOR)).await;
		assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
	}
}

#[tokio::test]
async fn a_change_made_through_the_api_is_stored_as_it_is_logged() {
	let world = world(30);
	let _log = scoped(Some(AuditLog::new(&world.data)));
	let (status, body) = request_with_body(
		&world.app,
		"POST",
		"/api/v1/keys",
		Some(TOKEN.as_str()),
		Some(json!({ "label": "made", "scopes": ["manage:read"] })),
	)
	.await;
	assert_eq!(status, StatusCode::CREATED, "{body}");
	let (status, body) = request(
		&world.app,
		"GET",
		"/api/v1/audit?event=key.created",
		Some(AUDITOR),
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{body}");
	let event = &body["events"][0];
	assert_eq!(event["subject"], "made");
	assert_eq!(event["scopes"], "manage:read");
	assert_eq!(event["key"], "configured-token");
	assert_eq!(event["client_ip"], "unknown");
}

/// What `AUDITOR` presents to the listing: its token, and the scope it holds.
fn auditor_auth() -> MatchedAuth {
	MatchedAuth {
		token: Some(AUDITOR.to_string()),
		client_ip: None,
		configured: false,
		acceptable_scopes: vec![Scope::AuditRead],
		account_scoped: false,
	}
}

/// A listing with its own places, so that no other test of this process
/// shares them.
#[tokio::test(start_paused = true)]
async fn a_listing_with_no_free_place_waits_then_answers_busy() {
	let world = world(30);
	seed(&world);
	let places = Arc::new(Semaphore::new(1));
	let _held = places.clone().acquire_owned().await.expect("place");
	let started = tokio::time::Instant::now();
	let error = super::read_page(
		world.state.clone(),
		auditor_auth(),
		Request::default(),
		places,
	)
	.await
	.expect_err("busy");
	assert!(started.elapsed() >= super::LISTING_WAIT);
	let response = axum::response::IntoResponse::into_response(error);
	assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test(start_paused = true)]
async fn a_place_freed_during_the_wait_lets_the_listing_through() {
	let world = world(30);
	seed(&world);
	let places = Arc::new(Semaphore::new(1));
	let held = places.clone().acquire_owned().await.expect("place");
	let call = tokio::spawn(super::read_page(
		world.state.clone(),
		auditor_auth(),
		Request::default(),
		places,
	));
	tokio::time::sleep(Duration::from_secs(1)).await;
	drop(held);
	let page = call.await.expect("joined").expect("listed");
	assert_eq!(page.0["kept"], json!(true));
}

#[tokio::test(start_paused = true)]
async fn a_listing_cancelled_while_it_waits_takes_no_place() {
	let world = world(30);
	seed(&world);
	let places = Arc::new(Semaphore::new(1));
	let held = places.clone().acquire_owned().await.expect("place");
	let call = tokio::spawn(super::read_page(
		world.state.clone(),
		auditor_auth(),
		Request::default(),
		places.clone(),
	));
	tokio::time::sleep(Duration::from_secs(1)).await;
	call.abort();
	let _ = call.await;
	drop(held);
	assert_eq!(places.available_permits(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_revoked_while_the_listing_holds_the_accounts_lists_nothing() {
	let world = world(30);
	seed(&world);
	let key = world.state.data_dir().display().to_string();
	let mut paused = crate::pause::hold("audit_read_under_lock", &key);
	let call = tokio::spawn(super::read_page(
		world.state.clone(),
		auditor_auth(),
		Request::default(),
		Arc::new(Semaphore::new(1)),
	));
	assert!(paused.reached().await, "the listing reached the pause");
	let mut keys = ApiKeyStore::open(&world.data).expect("key store");
	keys.remove("auditor").expect("revoke the auditor key");
	drop(keys);
	world
		.state
		.api_keys()
		.reload_file(&world.data.join("api_keys.toml"))
		.expect("reload the keys");
	drop(paused);
	let page = call.await.expect("joined").expect("listed");
	assert_eq!(page.0["events"], json!([]));
}

/// Drop the identifier of every account in `accounts.toml`, as the rows an
/// older release wrote hold none until the next start of the server.
fn strip_identifiers(data: &std::path::Path) {
	let file = data.join("accounts.toml");
	let mut table: toml::Table =
		toml::from_str(&std::fs::read_to_string(&file).expect("read")).expect("parse");
	let accounts = table
		.get_mut("accounts")
		.and_then(toml::Value::as_array_mut)
		.expect("accounts");
	for account in accounts.iter_mut().filter_map(toml::Value::as_table_mut) {
		account.remove("id");
	}
	std::fs::write(&file, toml::to_string(&table).expect("serialize")).expect("write");
}

#[tokio::test]
async fn an_account_without_an_identifier_is_not_listed_to_a_confined_key() {
	let world = world(30);
	strip_identifiers(&world.data);
	let log = AuditLog::new(&world.data);
	let legacy = crate::log_id::legacy("alice");
	log.append(
		now_epoch(),
		"account.enabled",
		&[("account", json!(legacy))],
	)
	.expect("append");

	let (status, body) = request(&world.app, "GET", "/api/v1/audit", Some(CONFINED)).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert!(names(&body).is_empty(), "{body}");

	let (status, body) = request(&world.app, "GET", "/api/v1/audit", Some(TOKEN.as_str())).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(names(&body), ["account.enabled"]);
}

#[tokio::test]
async fn a_legacy_name_pseudonym_does_not_bring_an_event_into_a_confined_listing() {
	let world = world(30);
	let log = AuditLog::new(&world.data);
	let legacy = crate::log_id::legacy("alice");
	log.append(
		now_epoch(),
		"account.enabled",
		&[("account", json!(legacy))],
	)
	.expect("append");

	let (status, body) = request(&world.app, "GET", "/api/v1/audit", Some(TOKEN.as_str())).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(names(&body), ["account.enabled"]);

	let (status, body) = request(&world.app, "GET", "/api/v1/audit", Some(CONFINED)).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert!(names(&body).is_empty(), "{body}");
}

/// The reader gives the accounts back once it has what it scans: a slow scan
/// does not keep the logins and the mail waiting meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_scan_does_not_hold_the_accounts() {
	let world = world(30);
	seed(&world);
	let key = world.state.data_dir().display().to_string();
	let mut paused = crate::pause::hold("audit_read_after_reach", &key);
	let call = tokio::spawn(super::read_page(
		world.state.clone(),
		auditor_auth(),
		Request::default(),
		Arc::new(Semaphore::new(1)),
	));
	assert!(paused.reached().await, "the listing reached the pause");
	let (taken_tx, taken_rx) = std::sync::mpsc::channel();
	let state = world.state.clone();
	std::thread::spawn(move || {
		let _held = state.store().hold_accounts().expect("hold");
		taken_tx.send(()).ok();
	});
	let taken = taken_rx.recv_timeout(Duration::from_secs(5)).is_ok();
	drop(paused);
	let _listed = call.await.expect("joined").expect("listed");
	assert!(taken, "the accounts were held during the scan");
}

#[tokio::test]
async fn the_domain_of_a_confined_key_matches_without_case() {
	let world = world(30);
	AuditLog::new(&world.data)
		.append(
			now_epoch(),
			"domain.added",
			&[("domain", json!("EXAMPLE.org"))],
		)
		.expect("append");
	let (status, body) = request(&world.app, "GET", "/api/v1/audit", Some(CONFINED)).await;
	assert_eq!(status, 200, "{body}");
	assert_eq!(names(&body), ["domain.added"]);
}

#[tokio::test]
async fn neither_credentials_nor_audit_read_brings_the_other() {
	let world = world(30);
	let (status, body) = request(&world.app, "GET", "/api/v1/audit", Some(DESK)).await;
	assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

	let path = "/api/v1/accounts/alice/password";
	let password = json!({ "password": "copper-meadow-signal-93" });
	let (status, body) = request_with_body(
		&world.app,
		"PUT",
		path,
		Some(AUDITOR),
		Some(password.clone()),
	)
	.await;
	assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
	// The same request goes through with the scope that does change it.
	let (status, body) =
		request_with_body(&world.app, "PUT", path, Some(DESK), Some(password)).await;
	assert!(status.is_success(), "{status}: {body}");
}
