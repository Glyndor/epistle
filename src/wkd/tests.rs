//! The names keys are asked by, and what the routes answer.

use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Arc, PoisonError};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode, header};
use tower::ServiceExt;

use super::{
	Gate, MAX_AGE, MAX_MISSED_AGE, REFRESH_WAIT, SCAN_LIMIT, STALE_WAIT, gated_router, hash,
	router, served_on,
};
use crate::directory_store::public_keys::fixtures::openpgp;
use crate::directory_store::{AccountStore, DirectoryHandle, DynamicAccount};
use crate::editable::LiveConfig;

#[test]
fn the_hash_is_the_one_of_the_draft() {
	// The example of draft-koch-openpgp-webkey-service: Joe.Doe@example.org.
	assert_eq!(hash("Joe.Doe"), "iy9q119eutrkn8s1mk4r39qejnbu3n5q");
	assert_eq!(hash("JOE.DOE"), hash("joe.doe"));
}

#[test]
fn a_plus_sign_and_letters_outside_ascii_are_part_of_the_name() {
	assert_ne!(hash("joe+news"), hash("joe"));
	// Only the ASCII letters are lowered.
	assert_eq!(hash("jóE"), hash("jóe"));
	assert_ne!(hash("JÓE"), hash("jóe"));
	for local in ["joe+news", "jóe"] {
		assert_eq!(hash(local).len(), 32, "{local}");
	}
}

/// `bob` with a key, `carol` without one.
fn app(dir: &Path, wkd: &str) -> (Router, Vec<u8>, Arc<LiveConfig>) {
	app_with(dir, wkd, router)
}

/// [`app`] with the routes made by `make`.
fn app_with(
	dir: &Path,
	wkd: &str,
	make: impl FnOnce(&Arc<LiveConfig>, DirectoryHandle) -> Router,
) -> (Router, Vec<u8>, Arc<LiveConfig>) {
	let store = AccountStore::open(
		dir,
		vec!["example.org".to_string()],
		std::collections::HashMap::new(),
		Vec::new(),
	)
	.expect("open store");
	for name in ["bob", "carol"] {
		store
			.add(DynamicAccount {
				name: name.to_string(),
				addresses: vec![format!("{name}@example.org")],
				password_hash: crate::smtp::auth::tests::base::hash(
					crate::test_support::fixtures::password(),
				),
				..DynamicAccount::default()
			})
			.expect("add");
	}
	let key = openpgp(1, &["Bob <bob@example.org>"]);
	store.add_public_key("bob", &key).expect("key");
	let config: crate::config::Config = toml::from_str(&format!(
		"hostname = \"mail.example.org\"\ndata_dir = {dir:?}\ndomains = [\"example.org\"]\n{wkd}"
	))
	.expect("config");
	let live = LiveConfig::new(config);
	(make(&live, store.handle()), key, live)
}

async fn get(app: &Router, host: &str, path: &str) -> (StatusCode, HeaderMap, Vec<u8>) {
	let request = Request::builder()
		.uri(path)
		.header(header::HOST, host)
		.body(Body::empty())
		.expect("request");
	let response = app.clone().oneshot(request).await.expect("response");
	let status = response.status();
	let headers = response.headers().clone();
	let body = axum::body::to_bytes(response.into_body(), usize::MAX)
		.await
		.expect("body");
	(status, headers, body.to_vec())
}

#[tokio::test]
async fn both_forms_serve_the_binary_key_and_the_policy() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, key, _) = app(dir.path(), "[wkd]\nenabled = true\n");
	let bob = hash("bob");
	for (host, path) in [
		(
			"Example.org:443",
			format!("/.well-known/openpgpkey/hu/{bob}?l=Bob"),
		),
		(
			"openpgpkey.example.org",
			format!("/.well-known/openpgpkey/example.org/hu/{bob}"),
		),
	] {
		let (status, headers, body) = get(&app, host, &path).await;
		assert_eq!(status, StatusCode::OK, "{path}");
		assert_eq!(headers[header::CONTENT_TYPE], "application/octet-stream");
		assert_eq!(headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
		assert_eq!(body, key);
	}
	for path in [
		"/.well-known/openpgpkey/policy",
		"/.well-known/openpgpkey/example.org/policy",
	] {
		let (status, _, body) = get(&app, "example.org", path).await;
		assert_eq!(status, StatusCode::OK, "{path}");
		assert!(body.is_empty());
	}
}

#[tokio::test]
async fn an_address_without_a_key_answers_as_one_that_does_not_exist() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, _, _) = app(dir.path(), "[wkd]\nenabled = true\n");
	let ask = async |local: &str| {
		let path = format!("/.well-known/openpgpkey/example.org/hu/{}", hash(local));
		get(&app, "openpgpkey.example.org", &path).await
	};
	let keyless = ask("carol").await;
	assert_eq!(keyless.0, StatusCode::NOT_FOUND);
	assert_eq!(keyless, ask("nobody").await);
}

#[tokio::test]
async fn nothing_is_served_when_off_or_for_another_domain() {
	for (wkd, domain) in [
		("", "example.org"),
		("[wkd]\nenabled = true\n", "example.net"),
	] {
		let dir = tempfile::tempdir().expect("tempdir");
		let (app, _, _) = app(dir.path(), wkd);
		for path in [
			format!("/.well-known/openpgpkey/{domain}/hu/{}", hash("bob")),
			format!("/.well-known/openpgpkey/{domain}/policy"),
		] {
			let (status, _, _) = get(&app, domain, &path).await;
			assert_eq!(status, StatusCode::NOT_FOUND, "{wkd:?} {path}");
		}
	}
}

/// The advanced form of the key request for `local` of example.org.
async fn ask(app: &Router, local: &str) -> (StatusCode, HeaderMap, Vec<u8>) {
	let path = format!("/.well-known/openpgpkey/example.org/hu/{}", hash(local));
	get(app, "openpgpkey.example.org", &path).await
}

#[tokio::test]
async fn an_answer_comes_from_the_index_and_reads_nothing_for_the_address() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, key, _) = app(dir.path(), "[wkd]\nenabled = true\n");
	assert_eq!(ask(&app, "bob").await.0, StatusCode::OK);
	std::fs::remove_dir_all(dir.path().join("accounts")).expect("remove accounts");
	let (status, _, body) = ask(&app, "bob").await;
	assert_eq!((status, body), (StatusCode::OK, key));
	assert_eq!(ask(&app, "carol").await, ask(&app, "nobody").await);
}

#[tokio::test]
async fn switching_it_off_stops_the_answers_before_the_index_ages() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, _, live) = app(dir.path(), "[wkd]\nenabled = true\n");
	assert_eq!(ask(&app, "bob").await.0, StatusCode::OK);
	let mut off = (*live.current()).clone();
	off.wkd.enabled = false;
	live.publish(off);
	assert_eq!(ask(&app, "bob").await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_key_that_cannot_be_decoded_is_left_out_of_the_answers() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, key, _) = app(dir.path(), "[wkd]\nenabled = true\n");
	let file = dir.path().join("accounts/bob/.public-keys.json");
	let text = std::fs::read(&file).expect("read keys");
	let mut stored: serde_json::Value = serde_json::from_slice(&text).expect("json");
	let mut damaged = stored["keys"][0].clone();
	damaged["data"] = "%%%".into();
	stored["keys"].as_array_mut().expect("keys").push(damaged);
	std::fs::write(&file, stored.to_string()).expect("write keys");
	let (status, _, body) = ask(&app, "bob").await;
	assert_eq!((status, body), (StatusCode::OK, key));
}

#[tokio::test]
async fn a_listener_without_tls_serves_no_key() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (_, _, live) = app(dir.path(), "[wkd]\nenabled = true\n");
	let store = AccountStore::open(
		dir.path(),
		vec!["example.org".to_string()],
		std::collections::HashMap::new(),
		Vec::new(),
	)
	.expect("open store");
	for (tls, expected) in [(false, StatusCode::NOT_FOUND), (true, StatusCode::OK)] {
		let app = served_on(&live, tls, store.handle());
		assert_eq!(ask(&app, "bob").await.0, expected, "tls: {tls}");
	}
}

/// `bob`'s key, asked over the advanced form, with every scan held by `gate`.
fn gated(dir: &Path, gate: &Arc<Gate>) -> (Router, Vec<u8>) {
	let gate = Arc::clone(gate);
	let (app, key, _) = app_with(dir, "[wkd]\nenabled = true\n", move |live, handle| {
		gated_router(live, handle, gate)
	});
	(app, key)
}

fn bob_path() -> String {
	format!("/.well-known/openpgpkey/example.org/hu/{}", hash("bob"))
}

/// Makes the index of `gate` look `by` older than it is.
fn age_index(gate: &Gate, by: Duration) {
	let mut state = gate.index.lock().unwrap_or_else(PoisonError::into_inner);
	let (made, _) = state.cache.as_mut().expect("the index");
	*made = Instant::now() - by;
}

async fn wait_for_scans(gate: &Gate, wanted: usize) {
	for _ in 0..10_000 {
		if gate.scans.load(Ordering::SeqCst) >= wanted {
			return;
		}
		tokio::task::yield_now().await;
	}
	panic!("the scan did not start");
}

#[tokio::test]
async fn cancelled_refresh_publishes_once() {
	let dir = tempfile::tempdir().expect("tempdir");
	let gate = Arc::new(Gate::new());
	let (app, key) = gated(dir.path(), &gate);
	let first = tokio::spawn({
		let app = app.clone();
		async move { get(&app, "openpgpkey.example.org", &bob_path()).await }
	});
	wait_for_scans(&gate, 1).await;
	first.abort();
	let second = tokio::spawn({
		let app = app.clone();
		async move { get(&app, "openpgpkey.example.org", &bob_path()).await }
	});
	gate.permits.add_permits(1);
	let (status, _, body) = second.await.expect("second request");
	assert_eq!((status, body), (StatusCode::OK, key.clone()));
	let (status, _, body) = get(&app, "openpgpkey.example.org", &bob_path()).await;
	assert_eq!((status, body), (StatusCode::OK, key));
	assert_eq!(gate.scans.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn refresh_wait_is_bounded() {
	let dir = tempfile::tempdir().expect("tempdir");
	let gate = Arc::new(Gate::new());
	let (app, key) = gated(dir.path(), &gate);
	let mut requests = Vec::new();
	for _ in 0..3 {
		let app = app.clone();
		requests.push(tokio::spawn(async move {
			let started = tokio::time::Instant::now();
			let (status, _, _) = get(&app, "openpgpkey.example.org", &bob_path()).await;
			(status, started.elapsed())
		}));
	}
	wait_for_scans(&gate, 1).await;
	for request in requests {
		let (status, elapsed) = request.await.expect("request");
		assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
		assert!(
			elapsed <= REFRESH_WAIT + std::time::Duration::from_secs(1),
			"waited {elapsed:?}"
		);
	}
	assert_eq!(gate.scans.load(Ordering::SeqCst), 1);
	gate.permits.add_permits(1);
	let (status, _, body) = get(&app, "openpgpkey.example.org", &bob_path()).await;
	assert_eq!((status, body), (StatusCode::OK, key));
	assert_eq!(gate.scans.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn failed_refresh_allows_retry() {
	let dir = tempfile::tempdir().expect("tempdir");
	let gate = Arc::new(Gate::new());
	let (app, key) = gated(dir.path(), &gate);
	gate.fail.store(true, Ordering::SeqCst);
	gate.permits.add_permits(1);
	let (status, _, _) = get(&app, "openpgpkey.example.org", &bob_path()).await;
	assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
	gate.permits.add_permits(1);
	let (status, _, body) = get(&app, "openpgpkey.example.org", &bob_path()).await;
	assert_eq!((status, body), (StatusCode::OK, key));
	assert_eq!(gate.scans.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_scan_that_panics_does_not_hold_back_later_requests() {
	let dir = tempfile::tempdir().expect("tempdir");
	let gate = Arc::new(Gate::new());
	let (app, key) = gated(dir.path(), &gate);
	gate.panic.store(true, Ordering::SeqCst);
	gate.permits.add_permits(1);
	let started = tokio::time::Instant::now();
	let (status, _, _) = get(&app, "openpgpkey.example.org", &bob_path()).await;
	assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
	assert!(
		started.elapsed() < REFRESH_WAIT,
		"waited {:?}",
		started.elapsed()
	);
	gate.permits.add_permits(1);
	let (status, _, body) = get(&app, "openpgpkey.example.org", &bob_path()).await;
	assert_eq!((status, body), (StatusCode::OK, key));
	assert_eq!(gate.scans.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn an_index_older_than_max_age_is_made_again() {
	let dir = tempfile::tempdir().expect("tempdir");
	let gate = Arc::new(Gate::new());
	let (app, key) = gated(dir.path(), &gate);
	gate.permits.add_permits(1);
	let (status, _, body) = get(&app, "openpgpkey.example.org", &bob_path()).await;
	assert_eq!((status, body), (StatusCode::OK, key));
	std::fs::remove_file(dir.path().join("accounts/bob/.public-keys.json")).expect("remove keys");
	{
		let mut state = gate.index.lock().unwrap_or_else(PoisonError::into_inner);
		let (made, _) = state.cache.as_mut().expect("the index was made");
		*made = Instant::now()
			.checked_sub(MAX_AGE + Duration::from_secs(1))
			.expect("an instant more than a second older than the start");
	}
	gate.permits.add_permits(1);
	let (status, _, _) = get(&app, "openpgpkey.example.org", &bob_path()).await;
	assert_eq!(status, StatusCode::NOT_FOUND);
	assert_eq!(gate.scans.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn an_index_older_than_the_missed_bound_is_not_served_when_the_scan_is_late() {
	let dir = tempfile::tempdir().expect("tempdir");
	let gate = Arc::new(Gate::new());
	let (app, _) = gated(dir.path(), &gate);
	gate.permits.add_permits(1);
	let (status, _, _) = get(&app, "openpgpkey.example.org", &bob_path()).await;
	assert_eq!(status, StatusCode::OK);
	{
		// The index is older than MAX_MISSED_AGE: the late scan leaves no former
		// index to serve, so the answer is the failure, not the old key.
		let mut state = gate.index.lock().unwrap_or_else(PoisonError::into_inner);
		let (made, _) = state.cache.as_mut().expect("the index");
		*made = Instant::now() - (MAX_MISSED_AGE + Duration::from_secs(1));
	}
	let (status, _, body) = get(&app, "openpgpkey.example.org", &bob_path()).await;
	assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
	assert!(body.is_empty());
}

#[tokio::test]
async fn two_keys_for_one_address_are_both_served_in_fingerprint_order() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, key, _) = app(dir.path(), "[wkd]\nenabled = true\n");
	let second = openpgp(2, &["Bob <bob@example.org>"]);
	let store = AccountStore::open(
		dir.path(),
		vec!["example.org".to_string()],
		std::collections::HashMap::new(),
		Vec::new(),
	)
	.expect("open store");
	store.add_public_key("bob", &second).expect("second key");
	let (status, _, body) = ask(&app, "bob").await;
	// The index orders the keys of one address by fingerprint.
	let mut stored = store.public_keys("bob").expect("keys");
	stored.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
	let both: Vec<u8> = stored
		.iter()
		.flat_map(|key| key.bytes().expect("bytes"))
		.collect();
	assert_eq!(both.len(), key.len() + second.len());
	assert_eq!((status, body), (StatusCode::OK, both));
}

async fn settle() {
	for _ in 0..200 {
		tokio::task::yield_now().await;
	}
}

#[tokio::test]
async fn a_waiter_woken_by_a_failed_refresh_waits_for_the_one_started_meanwhile() {
	let dir = tempfile::tempdir().expect("tempdir");
	let gate = Arc::new(Gate::new());
	let (app, _) = gated(dir.path(), &gate);
	let failed = Arc::new(tokio::sync::Notify::new());
	gate.index
		.lock()
		.unwrap_or_else(PoisonError::into_inner)
		.refreshing = Some(Arc::clone(&failed));
	let waiter = tokio::spawn({
		let app = app.clone();
		async move { get(&app, "openpgpkey.example.org", &bob_path()).await }
	});
	settle().await;
	// The refresh the waiter waits for ends without a result, and another
	// refresh starts before the waiter runs again.
	let next = Arc::new(tokio::sync::Notify::new());
	gate.index
		.lock()
		.unwrap_or_else(PoisonError::into_inner)
		.refreshing = Some(Arc::clone(&next));
	failed.notify_waiters();
	settle().await;
	// The next refresh publishes an empty index: the waiter is answered from it.
	{
		let mut state = gate.index.lock().unwrap_or_else(PoisonError::into_inner);
		state.cache = Some((Instant::now(), Arc::new(super::Keys::new())));
		state.refreshing = None;
	}
	next.notify_waiters();
	let (status, _, _) = waiter.await.expect("waiter");
	assert_eq!(status, StatusCode::NOT_FOUND);
	assert_eq!(gate.scans.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_scan_longer_than_the_wait_serves_the_former_index() {
	let dir = tempfile::tempdir().expect("tempdir");
	let gate = Arc::new(Gate::new());
	let (app, key) = gated(dir.path(), &gate);
	gate.permits.add_permits(1);
	let (status, _, _) = get(&app, "openpgpkey.example.org", &bob_path()).await;
	assert_eq!(status, StatusCode::OK);
	// The index is 31 s old when the next request arrives, so that request starts
	// a refresh, and the gate holds that scan: the request waits STALE_WAIT and is
	// answered from the index, which is still within MAX_MISSED_AGE.
	let age = MAX_AGE + Duration::from_secs(1);
	age_index(&gate, age);
	let started = tokio::time::Instant::now();
	let (status, _, body) = get(&app, "openpgpkey.example.org", &bob_path()).await;
	let waited = started.elapsed();
	assert_eq!((status, body), (StatusCode::OK, key));
	assert!(
		waited <= STALE_WAIT + Duration::from_secs(1),
		"waited {waited:?}"
	);
	assert!(
		age + waited < MAX_MISSED_AGE,
		"the index was {:?} old",
		age + waited
	);
	assert_eq!(gate.scans.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_failed_refresh_started_by_a_request_is_answered_from_the_index() {
	let dir = tempfile::tempdir().expect("tempdir");
	let gate = Arc::new(Gate::new());
	let (app, key) = gated(dir.path(), &gate);
	gate.permits.add_permits(1);
	let (status, _, _) = get(&app, "openpgpkey.example.org", &bob_path()).await;
	assert_eq!(status, StatusCode::OK);
	age_index(&gate, MAX_AGE + Duration::from_secs(1));
	gate.fail.store(true, Ordering::SeqCst);
	gate.permits.add_permits(1);
	let (status, _, body) = get(&app, "openpgpkey.example.org", &bob_path()).await;
	assert_eq!((status, body), (StatusCode::OK, key.clone()));
	assert_eq!(gate.scans.load(Ordering::SeqCst), 2);
	// The index was not replaced, so the next request starts the retry.
	gate.permits.add_permits(1);
	let (status, _, body) = get(&app, "openpgpkey.example.org", &bob_path()).await;
	assert_eq!((status, body), (StatusCode::OK, key));
	assert_eq!(gate.scans.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn a_scan_that_never_ends_is_abandoned_and_a_later_request_starts_another() {
	let dir = tempfile::tempdir().expect("tempdir");
	let gate = Arc::new(Gate::new());
	let (app, key) = gated(dir.path(), &gate);
	gate.permits.add_permits(1);
	let (status, _, _) = get(&app, "openpgpkey.example.org", &bob_path()).await;
	assert_eq!(status, StatusCode::OK);
	age_index(&gate, MAX_AGE + Duration::from_secs(1));
	// No permit is added: the scan this request starts never returns.
	let started = tokio::time::Instant::now();
	let (status, _, body) = get(&app, "openpgpkey.example.org", &bob_path()).await;
	let waited = started.elapsed();
	assert_eq!((status, body), (StatusCode::OK, key.clone()));
	assert!(
		waited <= STALE_WAIT + Duration::from_secs(1),
		"waited {waited:?}"
	);
	assert_eq!(gate.scans.load(Ordering::SeqCst), 2);
	// The scan is abandoned at SCAN_LIMIT, which clears its mark.
	tokio::time::sleep(SCAN_LIMIT + Duration::from_millis(100)).await;
	let (status, _, body) = get(&app, "openpgpkey.example.org", &bob_path()).await;
	assert_eq!((status, body), (StatusCode::OK, key));
	assert_eq!(gate.scans.load(Ordering::SeqCst), 3);
}
