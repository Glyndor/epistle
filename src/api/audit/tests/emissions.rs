//! The lines the display name and the suppression routes write. Each test
//! drives the route and reads the line back from the audit target, so a route
//! that stops writing its line fails here.

use axum::http::StatusCode;

use crate::api::router;
use crate::api::tests::base::{TOKEN, request, request_with_body, test_state};

use super::base::{CapturedEvent, audit_events, bootstrap_account, run_with_capture};

/// A display name change writes `account.display_name_changed` with the
/// account and the client address.
#[tokio::test(flavor = "multi_thread")]
async fn display_name_change_records_event() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = router(test_state(dir.path(), 0));
	bootstrap_account(&app, "dana").await;

	let events = run_with_capture(async {
		let (status, body) = request_with_body(
			&app,
			"PUT",
			"/api/v1/accounts/dana/display_name",
			Some(TOKEN.as_str()),
			Some(serde_json::json!({ "display_name": "Dana Ruiz" })),
		)
		.await;
		assert_eq!(status, StatusCode::OK, "{body}");
	});

	let audit = audit_events(&events);
	assert_eq!(audit.len(), 1, "{events:?}");
	assert_eq!(
		audit[0].fields.get("event").map(String::as_str),
		Some("account.display_name_changed")
	);
	assert_eq!(
		audit[0].fields.get("account").map(String::as_str),
		Some(crate::log_id::account("dana").as_str())
	);
	assert!(audit[0].fields.contains_key("client_ip"), "{events:?}");
}

/// A display name PUT that sends the name already stored changes nothing and
/// writes no line.
#[tokio::test(flavor = "multi_thread")]
async fn display_name_unchanged_writes_no_line() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = router(test_state(dir.path(), 0));
	bootstrap_account(&app, "dana").await;
	let body_json = serde_json::json!({ "display_name": "Dana Ruiz" });
	let (status, body) = request_with_body(
		&app,
		"PUT",
		"/api/v1/accounts/dana/display_name",
		Some(TOKEN.as_str()),
		Some(body_json.clone()),
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{body}");

	let events = run_with_capture(async {
		let (status, body) = request_with_body(
			&app,
			"PUT",
			"/api/v1/accounts/dana/display_name",
			Some(TOKEN.as_str()),
			Some(body_json),
		)
		.await;
		assert_eq!(status, StatusCode::OK, "{body}");
	});
	assert!(audit_events(&events).is_empty(), "{events:?}");
}

/// Adding an address to the global list writes `suppression.added` naming the
/// list `server`, with the address as its pseudonym.
#[tokio::test(flavor = "multi_thread")]
async fn suppression_add_records_event() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = router(test_state(dir.path(), 0));

	let events = run_with_capture(async {
		let (status, body) = request_with_body(
			&app,
			"POST",
			"/api/v1/suppression",
			Some(TOKEN.as_str()),
			Some(serde_json::json!({ "address": "bob@example.net" })),
		)
		.await;
		assert_eq!(status, StatusCode::OK, "{body}");
	});

	let audit = audit_events(&events);
	assert_eq!(audit.len(), 1, "{events:?}");
	assert_eq!(
		audit[0].fields.get("event").map(String::as_str),
		Some("suppression.added")
	);
	assert_eq!(
		audit[0].fields.get("list").map(String::as_str),
		Some("server")
	);
	assert_eq!(
		audit[0].fields.get("address").map(String::as_str),
		Some(crate::log_id::account("bob@example.net").as_str())
	);
}

/// Taking a listed address off the global list writes `suppression.removed`.
#[tokio::test(flavor = "multi_thread")]
async fn suppression_removal_records_event() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = router(test_state(dir.path(), 0));
	let (status, body) = request_with_body(
		&app,
		"POST",
		"/api/v1/suppression",
		Some(TOKEN.as_str()),
		Some(serde_json::json!({ "address": "bob@example.net" })),
	)
	.await;
	assert_eq!(status, StatusCode::OK, "{body}");

	let events = run_with_capture(async {
		let (status, body) = request(
			&app,
			"DELETE",
			"/api/v1/suppression/bob@example.net",
			Some(TOKEN.as_str()),
		)
		.await;
		assert_eq!(status, StatusCode::OK, "{body}");
	});

	let audit = audit_events(&events);
	assert_eq!(audit.len(), 1, "{events:?}");
	assert_eq!(
		audit[0].fields.get("event").map(String::as_str),
		Some("suppression.removed")
	);
	assert_eq!(
		audit[0].fields.get("list").map(String::as_str),
		Some("server")
	);
}

/// Taking off an address that is on no list changes nothing and writes no
/// line.
#[tokio::test(flavor = "multi_thread")]
async fn suppression_removal_of_an_unlisted_address_writes_no_line() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = router(test_state(dir.path(), 0));

	let events = run_with_capture(async {
		let (status, body) = request(
			&app,
			"DELETE",
			"/api/v1/suppression/ghost@example.net",
			Some(TOKEN.as_str()),
		)
		.await;
		assert_eq!(status, StatusCode::OK, "{body}");
	});
	assert!(audit_events(&events).is_empty(), "{events:?}");
}

/// A change of a tenant's list by a named key writes the list by its scope, the
/// label of the key, `unknown` for a client address that is not known, and the
/// address as its pseudonym only.
#[tokio::test(flavor = "multi_thread")]
async fn a_tenant_list_change_by_a_named_key_writes_the_scope_and_the_label() {
	let events = run_with_capture(async {
		crate::api::audit::log_suppression_change(
			crate::api::audit::SuppressionEvent::Added,
			"bob@example.net",
			"tenant:acme",
			Some("ops-key"),
			None,
		);
	});

	let audit = audit_events(&events);
	assert_eq!(audit.len(), 1, "{events:?}");
	let fields = &audit[0].fields;
	assert_eq!(fields.get("list").map(String::as_str), Some("tenant:acme"));
	assert_eq!(fields.get("key").map(String::as_str), Some("ops-key"));
	assert_eq!(fields.get("client_ip").map(String::as_str), Some("unknown"));
	assert_eq!(
		fields.get("address").map(String::as_str),
		Some(crate::log_id::account("bob@example.net").as_str())
	);
	assert!(
		!format!("{events:?}").contains("bob@example.net"),
		"the address is written as its pseudonym only"
	);
}

/// The `auth.busy` events of a capture. They carry the `epistle::auth` target,
/// which `audit_events` does not select.
fn auth_busy_events(events: &[CapturedEvent]) -> Vec<&CapturedEvent> {
	events
		.iter()
		.filter(|event| event.fields.get("event").map(String::as_str) == Some("auth.busy"))
		.collect()
}

/// An LDAP refusal names the directory and says whether the bind went out to it.
#[tokio::test(flavor = "multi_thread")]
async fn an_ldap_busy_names_the_directory_and_whether_it_was_reached() {
	for reached in [true, false] {
		let events = run_with_capture(async move {
			crate::api::audit::log_auth_busy(
				"bob",
				Some("203.0.113.5".parse().expect("address")),
				crate::config::Protocol::Imaps,
				crate::api::Busy::Ldap { reached },
			);
		});

		let audit = auth_busy_events(&events);
		assert_eq!(audit.len(), 1, "{events:?}");
		let fields = &audit[0].fields;
		assert_eq!(fields.get("reason").map(String::as_str), Some("ldap"));
		assert_eq!(
			fields.get("reached").map(String::as_str),
			Some(if reached { "true" } else { "false" })
		);
	}
}

/// The second factor is never reached: its refusal says so.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_factor_busy_never_reached_the_directory() {
	let events = run_with_capture(async {
		crate::api::audit::log_auth_busy(
			"bob",
			None,
			crate::config::Protocol::Imaps,
			crate::api::Busy::SecondFactor,
		);
	});

	let audit = auth_busy_events(&events);
	assert_eq!(audit.len(), 1, "{events:?}");
	let fields = &audit[0].fields;
	assert_eq!(
		fields.get("reason").map(String::as_str),
		Some("second_factor")
	);
	assert_eq!(fields.get("reached").map(String::as_str), Some("false"));
}
