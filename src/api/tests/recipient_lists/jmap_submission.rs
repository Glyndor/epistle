//! `EmailSubmission/set` under the lists of the account.

use axum::http::StatusCode;

use super::super::base::request_with_body;
use super::support::{
	ACCOUNT, SCOPE_DENY, allow_partner, allow_partner_senders, app, app_with, deny_blocked,
	deny_bob, scopes, secret,
};

/// Store a message in bob's mailbox and submit it to `recipient`; the method
/// response.
async fn submit(app: &axum::Router, dir: &std::path::Path, recipient: &str) -> serde_json::Value {
	let inbox = dir.join("accounts").join(ACCOUNT).join("new");
	std::fs::create_dir_all(&inbox).expect("mkdir");
	let id = uuid::Uuid::now_v7();
	let address = format!("{ACCOUNT}@example.org");
	std::fs::write(
		inbox.join(format!("{id}.eml")),
		format!("From: {address}\r\nTo: {recipient}\r\nSubject: hi\r\n\r\nbody\r\n"),
	)
	.expect("write");
	let request = serde_json::json!({
		"using": ["urn:ietf:params:jmap:submission"],
		"methodCalls": [["EmailSubmission/set", {
			"accountId": ACCOUNT,
			"create": { "s1": {
				"emailId": id.to_string(),
				"envelope": {"mailFrom": {"email": address},
					"rcptTo": [{"email": recipient}]},
			} },
		}, "c1"]],
	});
	let (status, body) =
		request_with_body(app, "POST", "/jmap/api", Some(&secret()), Some(request)).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	body["methodResponses"][0][1].clone()
}

#[tokio::test]
async fn a_denied_recipient_is_refused_and_named() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = app(dir.path(), deny_blocked());
	let response = submit(&app, dir.path(), "x@blocked.example").await;
	assert!(response["created"]["s1"].is_null(), "{response}");
	assert_eq!(response["notCreated"]["s1"]["type"], "forbiddenToSend");
	let description = response["notCreated"]["s1"]["description"]
		.as_str()
		.expect("a description");
	assert!(
		description.starts_with("recipient_not_allowed:"),
		"{description}"
	);
	assert!(description.contains("x@blocked.example"), "{description}");
}

#[tokio::test]
async fn a_recipient_the_lists_admit_still_submits() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = app(dir.path(), deny_blocked());
	let response = submit(&app, dir.path(), "x@other.example").await;
	assert!(response["created"]["s1"]["id"].is_string(), "{response}");
}

#[tokio::test]
async fn an_allow_list_admits_only_what_it_names() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = app(dir.path(), allow_partner());
	let refused = submit(&app, dir.path(), "x@elsewhere.example").await;
	assert_eq!(
		refused["notCreated"]["s1"]["type"], "forbiddenToSend",
		"{refused}"
	);
	let admitted = submit(&app, dir.path(), "x@partner.example").await;
	assert!(admitted["created"]["s1"]["id"].is_string(), "{admitted}");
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
	let refused = submit(&app, dir.path(), "x@blocked.example").await;
	assert_eq!(
		refused["notCreated"]["s1"]["type"], "forbiddenToSend",
		"{refused}"
	);
	let admitted = submit(&app, dir.path(), "x@other.example").await;
	assert!(admitted["created"]["s1"]["id"].is_string(), "{admitted}");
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
		let refused = submit(&app, dir.path(), refusing).await;
		assert_eq!(
			refused["notCreated"]["s1"]["type"], "forbiddenToSend",
			"{refusing}: {refused}"
		);
	}
	let admitted = submit(&app, dir.path(), "erin@example.org").await;
	assert!(admitted["created"]["s1"]["id"].is_string(), "{admitted}");
}
