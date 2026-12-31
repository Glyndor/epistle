//! The body of an enrolment is refused when it carries a field it does not
//! know, and then nothing is written. A write that waits for admission is
//! judged when it runs.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use serde_json::json;
use tower::ServiceExt;

use crate::api::state::ApiState;
use crate::directory_store::{AccountStore, DynamicAccount};

fn alice() -> DynamicAccount {
	DynamicAccount {
		name: "alice".to_string(),
		addresses: vec!["alice@a.test".to_string()],
		password_hash: crate::smtp::auth::tests::base::hash("a long enough password 1"),
		..DynamicAccount::default()
	}
}

#[tokio::test]
async fn an_enrolment_with_an_unknown_field_is_refused_and_writes_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data_dir = dir.path().canonicalize().expect("canonical");
	let domains = vec!["a.test".to_string()];
	let store = Arc::new(
		AccountStore::open(
			&data_dir,
			domains.clone(),
			std::collections::HashMap::new(),
			Vec::new(),
		)
		.expect("store"),
	);
	store.add(alice()).expect("account");
	let state = ApiState::new(
		&crate::smtp::auth::tests::base::hash(crate::api::tests::base::TOKEN.as_str()),
		data_dir.clone(),
		domains,
		store.clone(),
		crate::storage::FsSpool::open(&data_dir).expect("spool"),
	)
	.with_directory(store.handle());
	let request = Request::builder()
		.method("POST")
		.uri("/api/v1/accounts/alice/totp")
		.extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
			[127, 0, 0, 1],
			40000,
		))))
		.header(
			header::AUTHORIZATION,
			format!("Bearer {}", crate::api::tests::base::TOKEN.as_str()),
		)
		.header(header::CONTENT_TYPE, "application/json")
		.body(Body::from(
			json!({ "require_confirmaton": true }).to_string(),
		))
		.expect("request");

	let response = crate::api::router(state)
		.oneshot(request)
		.await
		.expect("response");
	let status = response.status();

	assert_eq!(status, StatusCode::BAD_REQUEST);
	assert!(store.dynamic("alice").expect("alice").totp_secret.is_none());
}

/// An account store with `alice`, and a state whose gate runs one job at a time.
fn gated(dir: &std::path::Path) -> (ApiState, Arc<AccountStore>) {
	let domains = vec!["a.test".to_string()];
	let store = Arc::new(
		AccountStore::open(
			dir,
			domains.clone(),
			std::collections::HashMap::new(),
			Vec::new(),
		)
		.expect("store"),
	);
	store.add(alice()).expect("account");
	let state = ApiState::new(
		&crate::smtp::auth::tests::base::hash(crate::api::tests::base::TOKEN.as_str()),
		dir.to_path_buf(),
		domains,
		store.clone(),
		crate::storage::FsSpool::open(dir).expect("spool"),
	)
	.with_directory(store.handle())
	.with_password_gate(1, 4);
	(state, store)
}

/// Send `body` to `path` while the only place of the gate is taken, run
/// `meanwhile` once the request waits for it, and then let both go on.
async fn while_it_waits(
	state: &ApiState,
	path: &'static str,
	body: String,
	meanwhile: impl FnOnce(),
) -> (StatusCode, String) {
	let (started, running) = tokio::sync::oneshot::channel();
	let (release, released) = std::sync::mpsc::channel::<()>();
	let holding = tokio::spawn({
		let state = state.clone();
		async move {
			state
				.gated_blocking(move |_| {
					started.send(()).expect("started");
					released.recv().expect("released");
				})
				.await
		}
	});
	running.await.expect("running");
	let app = crate::api::router(state.clone());
	let request = Request::builder()
		.method("POST")
		.uri(path)
		.extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
			[127, 0, 0, 1],
			40000,
		))))
		.header(
			header::AUTHORIZATION,
			format!("Bearer {}", crate::api::tests::base::TOKEN.as_str()),
		)
		.header(header::CONTENT_TYPE, "application/json")
		.body(Body::from(body))
		.expect("request");
	let waiting = tokio::spawn(async move { app.oneshot(request).await.expect("response") });
	for _ in 0..1_000 {
		if state.password_line_waiting() == 1 {
			break;
		}
		tokio::time::sleep(std::time::Duration::from_millis(5)).await;
	}
	assert_eq!(state.password_line_waiting(), 1);
	meanwhile();
	release.send(()).expect("release");
	assert!(holding.await.expect("join").is_ok());
	let response = waiting.await.expect("join");
	let status = response.status();
	let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
		.await
		.expect("body");
	(status, String::from_utf8_lossy(&bytes).into_owned())
}

fn replace_alice(store: &AccountStore) {
	store.remove("alice").expect("remove");
	store.add(alice()).expect("account");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_enrolment_that_waits_does_not_write_to_the_next_holder_of_the_name() {
	for require_confirmation in [false, true] {
		let dir = tempfile::tempdir().expect("tempdir");
		let data_dir = dir.path().canonicalize().expect("canonical");
		let (state, store) = gated(&data_dir);

		let (status, body) = while_it_waits(
			&state,
			"/api/v1/accounts/alice/totp",
			json!({ "require_confirmation": require_confirmation }).to_string(),
			|| replace_alice(&store),
		)
		.await;

		assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
		assert!(store.dynamic("alice").expect("alice").totp_secret.is_none());
		assert!(store.pending_totp("alice").expect("ledger").is_none());
	}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_confirmation_that_waits_does_not_activate_for_the_next_holder_of_the_name() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data_dir = dir.path().canonicalize().expect("canonical");
	let (state, store) = gated(&data_dir);
	let secret = crate::totp::new_secret().expect("secret");
	store
		.begin_totp_if("alice", &secret, |_| true)
		.expect("enrolment");
	let now = crate::limits::epoch_now();
	let key = crate::totp::decode_base32_secret(&secret).expect("base32");
	let code = format!("{:06}", crate::totp::totp(&key, now));

	let (status, body) = while_it_waits(
		&state,
		"/api/v1/accounts/alice/totp/confirm",
		json!({ "code": code }).to_string(),
		|| replace_alice(&store),
	)
	.await;

	assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
	assert!(!body.contains("recovery_codes"), "{body}");
	assert!(store.dynamic("alice").expect("alice").totp_secret.is_none());
}

#[tokio::test(start_paused = true)]
async fn a_wait_that_uses_the_whole_deadline_starts_no_work() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data_dir = dir.path().canonicalize().expect("canonical");
	let (state, _store) = gated(&data_dir);
	let place = state.hold_password_place().await;
	let (started, ran) = std::sync::mpsc::channel::<()>();
	let waiting = tokio::spawn({
		let state = state.clone();
		async move {
			state
				.gated_blocking(move |_| started.send(()).expect("sent"))
				.await
				.is_err()
		}
	});
	while state.password_line_waiting() == 0 {
		tokio::task::yield_now().await;
	}

	// The place is freed and the clock moved before the waiting task runs.
	drop(place);
	tokio::time::advance(std::time::Duration::from_secs(31)).await;

	assert!(waiting.await.expect("join"), "answered as a full gate");
	assert!(ran.recv().is_err(), "no work was started");
}

/// Send `body` to `path` while the only place of the gate is taken, free it 29 s
/// later, and let the work, held at the accounts lock, outlast those 30 s.
async fn answered_after_a_long_wait(
	state: &ApiState,
	data_dir: &std::path::Path,
	path: &'static str,
	body: String,
) -> (StatusCode, serde_json::Value) {
	let place = state.hold_password_place().await;
	let app = crate::api::router(state.clone());
	let request = Request::builder()
		.method("POST")
		.uri(path)
		.extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
			[127, 0, 0, 1],
			40000,
		))))
		.header(
			header::AUTHORIZATION,
			format!("Bearer {}", crate::api::tests::base::TOKEN.as_str()),
		)
		.header(header::CONTENT_TYPE, "application/json")
		.body(Body::from(body))
		.expect("request");
	let waiting = tokio::spawn(async move { app.oneshot(request).await.expect("response") });
	while state.password_line_waiting() == 0 {
		tokio::task::yield_now().await;
	}
	tokio::time::advance(std::time::Duration::from_secs(29)).await;
	let accounts = crate::storage::locked::lock_path(&data_dir.join("accounts.toml"));
	let held = crate::storage::lock::FileLock::acquire_within(
		&accounts,
		std::time::Duration::from_secs(1),
	)
	.expect("accounts");
	drop(place);
	while state.password_line_waiting() == 1 {
		tokio::task::yield_now().await;
	}
	tokio::time::advance(std::time::Duration::from_secs(2)).await;
	for _ in 0..10 {
		tokio::task::yield_now().await;
	}
	drop(held);
	let response = waiting.await.expect("join");
	let status = response.status();
	let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
		.await
		.expect("body");
	(status, serde_json::from_slice(&bytes).unwrap_or_default())
}

#[tokio::test(start_paused = true)]
async fn an_enrolment_that_started_late_answers_the_secret_in_force() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data_dir = dir.path().canonicalize().expect("canonical");
	let (state, store) = gated(&data_dir);

	let (status, body) = answered_after_a_long_wait(
		&state,
		&data_dir,
		"/api/v1/accounts/alice/totp",
		json!({}).to_string(),
	)
	.await;

	assert_eq!(status, StatusCode::OK, "{body}");
	let stored = store.dynamic("alice").expect("alice").totp_secret;
	assert_eq!(body["secret"].as_str(), stored.as_deref());
	assert!(stored.is_some());
}

#[tokio::test(start_paused = true)]
async fn a_confirmation_that_started_late_answers_its_recovery_codes() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data_dir = dir.path().canonicalize().expect("canonical");
	let (state, store) = gated(&data_dir);
	let secret = crate::totp::new_secret().expect("secret");
	store
		.begin_totp_if("alice", &secret, |_| true)
		.expect("enrolment");
	let key = crate::totp::decode_base32_secret(&secret).expect("base32");
	let code = format!("{:06}", crate::totp::totp(&key, crate::limits::epoch_now()));

	let (status, body) = answered_after_a_long_wait(
		&state,
		&data_dir,
		"/api/v1/accounts/alice/totp/confirm",
		json!({ "code": code }).to_string(),
	)
	.await;

	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(body["recovery_codes"].as_array().map(Vec::len), Some(10));
}
