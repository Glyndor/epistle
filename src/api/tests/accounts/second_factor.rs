//! Confirm before activation, and the recovery codes, over the API.

use super::base::{TOKEN, request, request_with_body, test_state};
use super::*;
use crate::api::ApiState;
use crate::api::audit::tests::base::{audit_blob, audit_events, run_with_capture};
use crate::test_support::fixtures;
use axum::http::StatusCode;
use serde_json::json;

const TOTP: &str = "/api/v1/accounts/bob/totp";
const CONFIRM: &str = "/api/v1/accounts/bob/totp/confirm";
const CODES: &str = "/api/v1/accounts/bob/totp/recovery-codes";

fn code(secret: &str, later: u64) -> String {
	let key = crate::totp::decode_base32_secret(secret).expect("base32");
	format!(
		"{:06}",
		crate::totp::totp(&key, crate::limits::epoch_now() + later)
	)
}

async fn app_with_bob(dir: &std::path::Path) -> (ApiState, axum::Router) {
	let state = test_state(dir, 0);
	let app = router(state.clone());
	let (status, body) = request_with_body(
		&app,
		"POST",
		"/api/v1/accounts",
		Some(TOKEN.as_str()),
		Some(json!({
			"name": "bob", "addresses": ["bob@example.org"], "password": fixtures::password()
		})),
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{body}");
	(state, app)
}

fn stored_secret(state: &ApiState) -> Option<String> {
	state.store().dynamic("bob").expect("bob").totp_secret
}

#[tokio::test]
async fn a_secret_takes_effect_only_once_a_code_confirms_it() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (state, app) = app_with_bob(dir.path()).await;
	let (status, _) = request(&app, "POST", TOTP, Some(TOKEN.as_str())).await;
	assert_eq!(status, StatusCode::OK);
	let old = stored_secret(&state);

	let (status, body) = request_with_body(
		&app,
		"POST",
		TOTP,
		Some(TOKEN.as_str()),
		Some(json!({ "require_confirmation": true })),
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{body}");
	let secret = body["secret"].as_str().expect("secret").to_string();
	assert!(stored_secret(&state) == old, "the old factor stays");

	let at = crate::limits::epoch_now();
	let near = [0u64, 30, 60].map(|later| code(&secret, later));
	let earlier = {
		let key = crate::totp::decode_base32_secret(&secret).expect("base32");
		format!("{:06}", crate::totp::totp(&key, at - 30))
	};
	let wrong = (0..10)
		.map(|digit| digit.to_string().repeat(6))
		.find(|candidate| !near.contains(candidate) && *candidate != earlier)
		.expect("a wrong code");
	let confirm = |code: String| {
		request_with_body(
			&app,
			"POST",
			CONFIRM,
			Some(TOKEN.as_str()),
			Some(json!({ "code": code })),
		)
	};
	let (status, _) = confirm(wrong).await;
	assert_eq!(status, StatusCode::FORBIDDEN);
	assert!(stored_secret(&state) == old, "a wrong code changes nothing");

	let used = code(&secret, 0);
	let (status, body) = confirm(used.clone()).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(body["recovery_codes"].as_array().expect("codes").len(), 10);
	assert!(
		stored_secret(&state).as_deref() == Some(secret.as_str()),
		"the confirmed secret is in force"
	);
	// The code that confirmed the secret does not sign in.
	let typed = format!("{}{used}", fixtures::password());
	assert_eq!(
		state.store().handle().current().authenticate(
			"bob",
			&typed,
			crate::config::Protocol::Imaps
		),
		None
	);
	let (status, _) = confirm(code(&secret, 30)).await;
	assert_eq!(status, StatusCode::CONFLICT, "nothing waits any more");
}

#[tokio::test]
async fn a_new_set_of_codes_needs_a_second_factor() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (state, app) = app_with_bob(dir.path()).await;
	let (status, _) = request(&app, "POST", CODES, Some(TOKEN.as_str())).await;
	assert_eq!(status, StatusCode::CONFLICT);
	let (status, _) = request(&app, "POST", TOTP, Some(TOKEN.as_str())).await;
	assert_eq!(status, StatusCode::OK);

	let (status, body) = request(&app, "POST", CODES, Some(TOKEN.as_str())).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	let codes = body["recovery_codes"].as_array().expect("codes");
	assert_eq!(codes.len(), 10);
	assert_eq!(
		state.store().recovery_codes("bob").expect("read"),
		Some((10, 0))
	);
}

/// Bob with a secret waiting for its confirmation.
async fn bob_waiting(dir: &std::path::Path) -> (ApiState, axum::Router, String) {
	let (state, app) = app_with_bob(dir).await;
	let (status, body) = request_with_body(
		&app,
		"POST",
		TOTP,
		Some(TOKEN.as_str()),
		Some(json!({ "require_confirmation": true })),
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{body}");
	let secret = body["secret"].as_str().expect("secret").to_string();
	(state, app, secret)
}

async fn post_code(app: &axum::Router, path: &str, code: String) -> StatusCode {
	let body = Some(json!({ "code": code }));
	request_with_body(app, "POST", path, Some(TOKEN.as_str()), body)
		.await
		.0
}

#[tokio::test]
async fn confirmation_and_new_codes_wait_for_a_place_in_the_password_gate() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (first, _, secret) = bob_waiting(dir.path()).await;
	let state = test_state(dir.path(), 0).with_password_gate(0, 0);
	let app = router(state);
	assert_eq!(
		post_code(&app, CONFIRM, code(&secret, 0)).await,
		StatusCode::TOO_MANY_REQUESTS
	);
	let (status, body) = request(&app, "POST", CODES, Some(TOKEN.as_str())).await;
	assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
	assert!(stored_secret(&first).is_none(), "nothing was activated");
}

#[tokio::test]
async fn one_of_two_confirmations_of_the_same_secret_activates_it() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (state, app, secret) = bob_waiting(dir.path()).await;
	let (first, second) = tokio::join!(
		post_code(&app, CONFIRM, code(&secret, 0)),
		post_code(&app, CONFIRM, code(&secret, 0)),
	);
	let activated = [first, second]
		.iter()
		.filter(|s| **s == StatusCode::OK)
		.count();
	assert_eq!(activated, 1, "{first} {second}");
	assert!(stored_secret(&state) == Some(secret));
}

#[tokio::test]
async fn a_held_account_file_delays_the_confirmation_and_nothing_else() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (state, app, secret) = bob_waiting(dir.path()).await;
	let file = crate::storage::locked::lock_path(&dir.path().join("accounts.toml"));
	let held = crate::storage::lock::FileLock::acquire(&file).expect("lock");
	let confirmation = post_code(&app, CONFIRM, code(&secret, 0));
	tokio::pin!(confirmation);
	tokio::select! {
		biased;
		status = &mut confirmation => panic!("answered first with {status}"),
		(status, _) = request(&app, "GET", "/api/v1/accounts", Some(TOKEN.as_str())) => {
			assert_eq!(status, StatusCode::OK);
		}
	}
	assert_eq!(confirmation.await, StatusCode::SERVICE_UNAVAILABLE);
	drop(held);
	assert!(stored_secret(&state).is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn work_given_up_keeps_its_gate_place_until_it_ends() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = test_state(dir.path(), 0).with_password_gate(1, 0);
	let (started, running) = tokio::sync::oneshot::channel();
	let (release, released) = std::sync::mpsc::channel::<()>();
	let task = tokio::spawn({
		let state = state.clone();
		async move {
			state
				.gated_blocking(move |_| {
					started.send(()).expect("started");
					released.recv().expect("released");
				})
				.await
				.is_ok()
		}
	});
	running.await.expect("running");
	task.abort();
	let _ = task.await;
	assert_eq!(state.password_places_free(), 0);
	assert!(state.gated_blocking(|_| ()).await.is_err());
	release.send(()).expect("release");
	for _ in 0..1_000_000 {
		if state.password_places_free() == 1 {
			return;
		}
		tokio::task::yield_now().await;
	}
	panic!("the place was not given back");
}

#[tokio::test]
async fn without_require_confirmation_the_secret_is_in_force_at_once() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (state, app) = app_with_bob(dir.path()).await;
	for body in [
		None,
		Some(json!({})),
		Some(json!({ "require_confirmation": false })),
	] {
		let (status, answer) =
			request_with_body(&app, "POST", TOTP, Some(TOKEN.as_str()), body).await;
		assert_eq!(status, StatusCode::OK, "{answer}");
		assert!(answer.get("recovery_codes").is_none());
		assert!(stored_secret(&state).as_deref() == answer["secret"].as_str());
		assert!(state.store().pending_totp("bob").expect("read").is_none());
	}
}

#[tokio::test]
async fn a_direct_change_leaves_nothing_to_confirm() {
	for method in ["POST", "DELETE"] {
		let dir = tempfile::tempdir().expect("tempdir");
		let (state, app, secret) = bob_waiting(dir.path()).await;
		let (status, body) = request(&app, method, TOTP, Some(TOKEN.as_str())).await;
		assert_eq!(status, StatusCode::OK, "{method} {body}");
		let changed = stored_secret(&state);

		let confirmation = Some(json!({ "code": code(&secret, 0) }));
		let (status, body) =
			request_with_body(&app, "POST", CONFIRM, Some(TOKEN.as_str()), confirmation).await;

		assert_eq!(status, StatusCode::CONFLICT, "{method} {body}");
		assert!(
			body.to_string().contains("No enrolment is waiting"),
			"{body}"
		);
		assert!(stored_secret(&state) == changed, "{method}");
	}
}

#[tokio::test]
async fn an_expired_secret_is_not_confirmed() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (state, app, secret) = bob_waiting(dir.path()).await;
	let ledger = dir.path().join("second_factor.toml");
	let past: Vec<String> = std::fs::read_to_string(&ledger)
		.expect("read")
		.lines()
		.map(|line| {
			if line.starts_with("expires_at") {
				"expires_at = 1".to_string()
			} else {
				line.to_string()
			}
		})
		.collect();
	std::fs::write(&ledger, past.join("\n")).expect("write");

	let status = post_code(&app, CONFIRM, code(&secret, 0)).await;
	assert_eq!(status, StatusCode::CONFLICT);
	assert!(stored_secret(&state).is_none());
}

#[tokio::test]
async fn wrong_codes_spend_the_allowance_of_a_failed_sign_in() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (_, app) = app_with_bob(dir.path()).await;
	// Not six digits, so never the code of any secret.
	for enrolment in 0..4 {
		let (status, _) = request_with_body(
			&app,
			"POST",
			TOTP,
			Some(TOKEN.as_str()),
			Some(json!({ "require_confirmation": true })),
		)
		.await;
		assert_eq!(status, StatusCode::OK, "enrolment {enrolment}");
		for attempt in 0..5 {
			let status = post_code(&app, CONFIRM, "wrong".to_string()).await;
			assert_eq!(status, StatusCode::FORBIDDEN, "attempt {attempt}");
		}
	}
	let (status, _) = request(&app, "GET", "/api/v1/accounts", Some(TOKEN.as_str())).await;
	assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn recovery_codes_are_answered_once_and_each_signs_in_once() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (state, app, secret) = bob_waiting(dir.path()).await;
	let (status, body) = request_with_body(
		&app,
		"POST",
		CONFIRM,
		Some(TOKEN.as_str()),
		Some(json!({ "code": code(&secret, 0) })),
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{body}");
	let first = body["recovery_codes"][0].as_str().expect("code");
	let typed = format!("{}{first}", fixtures::password());
	let sign_in = || {
		state
			.store()
			.handle()
			.current()
			.authenticate("bob", &typed, crate::config::Protocol::Imaps)
	};
	assert!(sign_in().is_some());
	assert!(sign_in().is_none());

	let (_, account) = request(&app, "GET", "/api/v1/accounts", Some(TOKEN.as_str())).await;
	assert!(!account.to_string().contains(first), "{account}");
	let ledger = std::fs::read_to_string(dir.path().join("second_factor.toml")).expect("read");
	assert!(!ledger.contains(first), "the codes are stored hashed");

	let (status, body) = request(&app, "POST", CODES, Some(TOKEN.as_str())).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	assert!(!body.to_string().contains(first), "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn each_change_leaves_one_audit_event_without_secrets_or_codes() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (_, app) = app_with_bob(dir.path()).await;
	let mut hidden = Vec::new();
	let events = run_with_capture(async {
		let (status, body) = request_with_body(
			&app,
			"POST",
			TOTP,
			Some(TOKEN.as_str()),
			Some(json!({ "require_confirmation": true })),
		)
		.await;
		assert_eq!(status, StatusCode::OK, "{body}");
		let secret = body["secret"].as_str().expect("secret").to_string();
		let confirmation = Some(json!({ "code": code(&secret, 0) }));
		hidden.push(secret);
		for (path, body) in [(CONFIRM, confirmation), (CODES, None)] {
			let (status, answer) =
				request_with_body(&app, "POST", path, Some(TOKEN.as_str()), body).await;
			assert_eq!(status, StatusCode::OK, "{answer}");
			for code in answer["recovery_codes"].as_array().expect("codes") {
				hidden.push(code.as_str().expect("code").to_string());
			}
		}
	});

	let kinds: Vec<&str> = audit_events(&events)
		.iter()
		.filter_map(|event| event.fields.get("event").map(String::as_str))
		.collect();
	assert_eq!(
		kinds,
		[
			"account.totp_enrolled",
			"account.totp_recovery_codes_replaced"
		]
	);
	let logged = audit_blob(&events);
	assert_eq!(hidden.len(), 21);
	for value in &hidden {
		assert!(!logged.contains(value), "a secret or a code was logged");
	}
}

/// The status of `body` sent as it is, for answers that are not JSON.
async fn post_raw(app: &axum::Router, path: &str, body: String) -> StatusCode {
	use tower::ServiceExt;

	let request = axum::http::Request::post(path)
		.header("authorization", format!("Bearer {}", TOKEN.as_str()))
		.header("content-type", "application/json")
		.body(axum::body::Body::from(body))
		.expect("request");
	app.clone()
		.oneshot(request)
		.await
		.expect("response")
		.status()
}

#[tokio::test]
async fn a_body_these_routes_do_not_read_writes_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (state, app, secret) = bob_waiting(dir.path()).await;
	let records = dir.path().join("second_factor.toml");
	let before = std::fs::read_to_string(&records).expect("records");

	let large = json!({ "code": "1".repeat(5000) }).to_string();
	for path in [TOTP, CONFIRM] {
		let status = post_raw(&app, path, large.clone()).await;
		assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{path}");
	}
	for body in [
		json!({ "code": code(&secret, 0), "extra": 1 }),
		json!({ "code": "1".repeat(20) }),
	] {
		let (status, answer) =
			request_with_body(&app, "POST", CONFIRM, Some(TOKEN.as_str()), Some(body)).await;
		assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
	}

	let after = std::fs::read_to_string(&records).expect("records");
	assert!(after == before, "the records were written");
	assert!(stored_secret(&state).is_none());
}

#[tokio::test]
async fn of_two_enrolments_only_the_second_is_confirmed() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (state, app, first) = bob_waiting(dir.path()).await;
	let (status, body) = request_with_body(
		&app,
		"POST",
		TOTP,
		Some(TOKEN.as_str()),
		Some(json!({ "require_confirmation": true })),
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{body}");
	let second = body["secret"].as_str().expect("secret").to_string();

	let status = post_code(&app, CONFIRM, code(&first, 0)).await;
	assert_eq!(status, StatusCode::FORBIDDEN);
	assert!(stored_secret(&state).is_none());

	let status = post_code(&app, CONFIRM, code(&second, 0)).await;
	assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn a_password_changed_after_the_enrolment_refuses_the_confirmation() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (state, app, secret) = bob_waiting(dir.path()).await;
	let (status, body) = request_with_body(
		&app,
		"PUT",
		"/api/v1/accounts/bob/password",
		Some(TOKEN.as_str()),
		Some(json!({ "password": format!("{}-changed", fixtures::password()) })),
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{body}");

	let (status, body) = request_with_body(
		&app,
		"POST",
		CONFIRM,
		Some(TOKEN.as_str()),
		Some(json!({ "code": code(&secret, 0) })),
	)
	.await;

	assert_eq!(status, StatusCode::CONFLICT, "{body}");
	assert!(body.to_string().contains("credentials"), "{body}");
	assert!(stored_secret(&state).is_none());
}
