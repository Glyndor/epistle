//! `POST /api/v1/send` refuses a local recipient that does not exist with
//! `400 unknown_recipient`, naming the address the client wrote, and with
//! nothing stored: no queue entry, no copy in Sent, and the budget refunded.
//! An account that does not receive answers the same as one that does not
//! exist.

use super::base::{TOKEN, request_with_body};
use super::router;
use super::*;
use crate::smtp::ratelimit::SendLimiter;
use crate::storage::SplitDelivery;
use axum::http::StatusCode;
use std::sync::Arc;

pub(in crate::api::tests) fn account(
	name: &str,
	domain: &str,
	receive: Option<bool>,
) -> crate::config::Account {
	crate::config::Account {
		send: None,
		receive,
		display_name: None,
		name: name.to_string(),
		addresses: vec![format!("{name}@{domain}")],
		password_hash: Some("$argon2id$secret".to_string()),
		catch_all: Vec::new(),
		quota_bytes: None,
		forward: Vec::new(),
		forward_keep_local: true,
		allowed_protocols: None,
	}
}

/// A state whose local domains and accounts are the given ones, with the
/// routing sink the server builds over the same directory, so that a send
/// is resolved before anything is stored.
pub(in crate::api::tests) fn state_with(
	dir: &std::path::Path,
	domains: &[&str],
	accounts: Vec<crate::config::Account>,
) -> ApiState {
	let domains: Vec<String> = domains.iter().map(|d| d.to_string()).collect();
	let store = std::sync::Arc::new(
		crate::directory_store::AccountStore::open(
			dir,
			domains.clone(),
			std::collections::HashMap::new(),
			accounts,
		)
		.expect("open store"),
	);
	ApiState::new(
		&crate::smtp::auth::tests::base::hash(TOKEN.as_str()),
		dir.to_path_buf(),
		domains,
		store.clone(),
		crate::storage::FsSpool::open(dir).expect("spool"),
	)
	.with_directory(store.handle())
	.with_outbound(Arc::new(
		SplitDelivery::new(dir, store.handle()).expect("sink"),
	))
}

/// The state every send test here starts from: alice alone on example.org.
pub(in crate::api::tests) fn alice_only(dir: &std::path::Path) -> ApiState {
	state_with(
		dir,
		&["example.org"],
		vec![account("alice", "example.org", None)],
	)
}

pub(in crate::api::tests) fn queued(dir: &std::path::Path) -> usize {
	crate::storage::FsSpool::open(dir)
		.expect("spool")
		.list()
		.expect("list")
		.len()
}

pub(in crate::api::tests) async fn send_to(
	app: &axum::Router,
	to: &[&str],
) -> (StatusCode, serde_json::Value) {
	request_with_body(
		app,
		"POST",
		"/api/v1/send",
		Some(TOKEN.as_str()),
		Some(serde_json::json!({
			"from": "alice@example.org",
			"to": to,
			"subject": "hi",
			"text": "body"
		})),
	)
	.await
}

fn assert_unknown(status: StatusCode, body: &serde_json::Value, recipient: &str) {
	assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
	assert_eq!(body["error"]["code"], "unknown_recipient", "{body}");
	assert_eq!(
		body["error"]["message"],
		format!("{recipient} does not exist on this server."),
		"{body}"
	);
}

#[tokio::test]
async fn an_unknown_address_of_an_own_domain_is_refused_by_name() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = router(alice_only(dir.path()));

	let (status, body) = send_to(&app, &["ghost@example.org"]).await;

	assert_unknown(status, &body, "ghost@example.org");
	assert_eq!(queued(dir.path()), 0, "nothing queued");
}

#[tokio::test]
async fn an_unknown_recipient_refunds_the_submission_budget() {
	let dir = tempfile::tempdir().expect("tempdir");
	let limiter = Arc::new(SendLimiter::for_authenticated_keys(60));
	let app = router(alice_only(dir.path()).with_submission_limit(Some(limiter), Some(1)));

	let (status, body) = send_to(&app, &["ghost@example.org"]).await;
	assert_unknown(status, &body, "ghost@example.org");

	let (status, body) = send_to(&app, &["bob@elsewhere.example"]).await;
	assert_eq!(
		status,
		StatusCode::OK,
		"the refused send was refunded: {body}"
	);
}

#[tokio::test]
async fn an_unknown_address_of_another_tenants_domain_gets_the_same_answer() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = router(state_with(
		dir.path(),
		&["example.org", "other.example"],
		vec![
			account("alice", "example.org", None),
			account("dana", "other.example", None),
		],
	));

	let (status, body) = send_to(&app, &["ghost@other.example"]).await;

	assert_unknown(status, &body, "ghost@other.example");
	assert_eq!(queued(dir.path()), 0, "nothing queued");
}

#[tokio::test]
async fn one_good_and_one_unknown_recipient_deliver_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = router(alice_only(dir.path()));

	// Guard: a send to the good recipient alone is delivered, so the refusal
	// below cannot pass because the routing sink is not in the path.
	let (status, body) = send_to(&app, &["alice@example.org"]).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	let delivered = super::send_outbound::alice_messages(dir.path()).len();
	assert!(delivered > 0, "the good recipient gets its own delivery");

	let (status, body) = send_to(&app, &["alice@example.org", "ghost@example.org"]).await;

	assert_unknown(status, &body, "ghost@example.org");
	assert_eq!(queued(dir.path()), 0, "no queue entry");
	assert_eq!(
		super::send_outbound::alice_messages(dir.path()).len(),
		delivered,
		"no new copy in Sent and no new delivery to alice"
	);
}

#[tokio::test]
async fn an_account_that_does_not_receive_answers_as_an_unknown_one() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = router(state_with(
		dir.path(),
		&["example.org"],
		vec![
			account("alice", "example.org", None),
			account("bob", "example.org", Some(false)),
		],
	));

	let (status, body) = send_to(&app, &["bob@example.org"]).await;

	assert_unknown(status, &body, "bob@example.org");
	assert_eq!(queued(dir.path()), 0, "nothing queued");
}

#[tokio::test]
async fn an_address_of_an_outside_domain_is_queued_as_before() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = router(alice_only(dir.path()));

	let (status, body) = send_to(&app, &["bob@elsewhere.example"]).await;

	assert_eq!(status, StatusCode::OK, "{body}");
	assert_eq!(queued(dir.path()), 1);
}
