//! The line a restore writes: `account.archive_restored`, with the account and
//! the client address.

use axum::http::StatusCode;

use crate::api::audit::tests::base::{audit_events, run_with_capture};
use crate::api::tests::base::{TOKEN, request};

use super::base::{archive_test_state, seed_one_archived_message};

#[tokio::test(flavor = "multi_thread")]
async fn archive_restore_records_event() {
	let (dir, state) = archive_test_state().await;
	let id = seed_one_archived_message(&dir).await;
	let app = super::super::super::super::router(state);

	let events = run_with_capture(async {
		let (status, body) = request(
			&app,
			"POST",
			&format!("/api/v1/accounts/alice/archive/{id}/restore"),
			Some(TOKEN.as_str()),
		)
		.await;
		assert_eq!(status, StatusCode::OK, "{body}");
	});

	let audit = audit_events(&events);
	assert_eq!(audit.len(), 1, "{events:?}");
	assert_eq!(
		audit[0].fields.get("event").map(String::as_str),
		Some("account.archive_restored")
	);
	assert_eq!(
		audit[0].fields.get("account").map(String::as_str),
		Some(crate::log_id::account("alice").as_str())
	);
	assert!(audit[0].fields.contains_key("client_ip"), "{events:?}");
}
