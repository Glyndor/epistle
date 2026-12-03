//! `POST /api/v1/send` under the lists of the account.

use axum::http::StatusCode;

use super::super::base::request_with_body;
use super::support::{
	SCOPE_DENY, allow_partner, allow_partner_senders, app, app_with, deny_blocked, deny_bob,
	scopes, secret,
};

fn body(to: &[&str]) -> serde_json::Value {
	serde_json::json!({
		"from": "bob@example.org", "to": to, "subject": "hi", "text": "hello",
	})
}

async fn send(app: &axum::Router, to: &[&str]) -> (StatusCode, serde_json::Value) {
	request_with_body(app, "POST", "/api/v1/send", Some(&secret()), Some(body(to))).await
}

#[tokio::test]
async fn a_denied_recipient_is_refused_with_a_stable_code_and_named() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = app(dir.path(), deny_blocked());
	let (status, response) = send(&app, &["x@blocked.example"]).await;
	assert_eq!(status, StatusCode::FORBIDDEN, "{response}");
	assert_eq!(response["error"]["code"], "recipient_not_allowed");
	assert!(
		response["error"]["message"]
			.as_str()
			.is_some_and(|message| message.contains("x@blocked.example")),
		"{response}"
	);
}

#[tokio::test]
async fn one_denied_recipient_refuses_the_whole_submission() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = app(dir.path(), deny_blocked());
	let (status, response) = send(&app, &["x@other.example", "y@blocked.example"]).await;
	assert_eq!(status, StatusCode::FORBIDDEN, "{response}");
	assert_eq!(response["error"]["code"], "recipient_not_allowed");
}

#[tokio::test]
async fn a_recipient_the_lists_admit_still_goes_through() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = app(dir.path(), deny_blocked());
	let (status, response) = send(&app, &["x@other.example"]).await;
	assert_eq!(status, StatusCode::OK, "{response}");
}

#[tokio::test]
async fn an_allow_list_admits_only_what_it_names() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = app(dir.path(), allow_partner());
	let (status, response) = send(&app, &["x@elsewhere.example"]).await;
	assert_eq!(status, StatusCode::FORBIDDEN, "{response}");
	assert_eq!(response["error"]["code"], "recipient_not_allowed");
	let (status, response) = send(&app, &["x@partner.example"]).await;
	assert_eq!(status, StatusCode::OK, "{response}");
}

#[tokio::test]
async fn an_account_without_lists_sends_anywhere() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = app(dir.path(), Default::default());
	let (status, response) = send(&app, &["x@blocked.example"]).await;
	assert_eq!(status, StatusCode::OK, "{response}");
}

#[tokio::test]
async fn a_recipient_a_scope_denies_is_refused_as_on_smtp() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = app_with(
		dir.path(),
		Default::default(),
		Some(scopes(SCOPE_DENY)),
		Vec::new(),
	);
	let (status, response) = send(&app, &["x@blocked.example"]).await;
	assert_eq!(status, StatusCode::FORBIDDEN, "{response}");
	assert_eq!(response["error"]["code"], "recipient_not_allowed");
	let (status, response) = send(&app, &["x@other.example"]).await;
	assert_eq!(status, StatusCode::OK, "{response}");
}

#[tokio::test]
async fn a_local_recipient_whose_lists_refuse_the_sender_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = app_with(
		dir.path(),
		Default::default(),
		None,
		vec![
			("carol", deny_bob()),
			("dave", allow_partner_senders()),
			("erin", Default::default()),
		],
	);
	for refusing in ["carol@example.org", "dave@example.org"] {
		let (status, response) = send(&app, &[refusing]).await;
		assert_eq!(status, StatusCode::FORBIDDEN, "{refusing}: {response}");
		assert_eq!(response["error"]["code"], "recipient_not_allowed");
	}
	let (status, response) = send(&app, &["erin@example.org"]).await;
	assert_eq!(status, StatusCode::OK, "{response}");
}
