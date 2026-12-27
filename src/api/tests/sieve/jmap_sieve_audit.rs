//! The audit lines of the JMAP calls that change a sieve script or the
//! automatic reply: one line for each change, none for a call that is refused,
//! and never the text of a script or of a reply in any of them.

use serde_json::{Value, json};

use super::base::TOKEN;
use super::jmap_sieve_support::{app, call_as_alice, upload};
use crate::api::audit::tests::base::{CapturedEvent, audit_blob, audit_events, run_with_capture};

/// Script content that no audit line may carry.
const SCRIPT: &[u8] = b"require \"fileinto\";\r\nfileinto \"Quarantine-Marker\";\r\n";

/// The value of the field `name` of a captured line.
fn field<'a>(line: &'a CapturedEvent, name: &str) -> Option<&'a str> {
	line.fields.get(name).map(String::as_str)
}

/// `SieveScript/set` for alice with `args` merged in.
async fn set(app: &axum::Router, args: Value) -> Value {
	let mut full = json!({"accountId": "alice"});
	full.as_object_mut()
		.expect("object")
		.extend(args.as_object().expect("object").clone());
	call_as_alice(app, "SieveScript/set", full).await
}

#[tokio::test(flavor = "multi_thread")]
async fn each_script_change_writes_one_line_without_the_script() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = app(dir.path());
	let blob = upload(&app, TOKEN.as_str(), "alice", SCRIPT).await;
	let mut created = Value::Null;
	let events = run_with_capture(async {
		created = set(
			&app,
			json!({"create": {"a": {"name": "marker", "blobId": blob}}}),
		)
		.await;
	});
	let id = created[1]["created"]["a"]["id"]
		.as_str()
		.expect("id")
		.to_string();
	let audit = audit_events(&events);
	assert_eq!(audit.len(), 1, "{events:?}");
	let account = crate::log_id::account("alice");
	assert_eq!(field(audit[0], "event"), Some("sieve.script_changed"));
	assert_eq!(field(audit[0], "account"), Some(account.as_str()));
	assert_eq!(field(audit[0], "object"), Some("SieveScript"));
	assert_eq!(field(audit[0], "id"), Some(id.as_str()));
	assert_eq!(field(audit[0], "action"), Some("created"));
	assert_eq!(field(audit[0], "key"), Some("configured-token"));
	assert_eq!(field(audit[0], "client_ip"), Some("unknown"));
	let blob = audit_blob(&events);
	assert!(
		!blob.contains("Quarantine-Marker"),
		"the audit carried the script: {blob}"
	);

	// A change of the script writes its own line, and so does its destruction.
	let mut updated = Value::Null;
	let events = run_with_capture(async {
		updated = set(&app, json!({"update": {(id.clone()): {"name": "renamed"}}})).await;
	});
	assert!(updated[1]["updated"].get(&id).is_some(), "{updated}");
	let audit = audit_events(&events);
	assert_eq!(audit.len(), 1, "{events:?}");
	assert_eq!(field(audit[0], "action"), Some("updated"));
	assert_eq!(field(audit[0], "id"), Some(id.as_str()));

	let mut destroyed = Value::Null;
	let events = run_with_capture(async {
		destroyed = set(&app, json!({"destroy": [id.clone()]})).await;
	});
	assert_eq!(destroyed[1]["destroyed"], json!([id]), "{destroyed}");
	let audit = audit_events(&events);
	assert_eq!(audit.len(), 1, "{events:?}");
	assert_eq!(field(audit[0], "action"), Some("destroyed"));
	assert_eq!(field(audit[0], "id"), Some(id.as_str()));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_script_call_writes_no_line() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = app(dir.path());
	let blob = upload(&app, TOKEN.as_str(), "alice", SCRIPT).await;
	let mut refused = Value::Null;
	let events = run_with_capture(async {
		refused = set(
			&app,
			json!({"ifInState": "not-a-state", "create": {"a": {"name": "marker", "blobId": blob}}}),
		)
		.await;
	});
	assert_eq!(refused[0], "error", "{refused}");
	assert_eq!(refused[1]["type"], "stateMismatch", "{refused}");
	assert!(audit_events(&events).is_empty(), "{events:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_vacation_reply_changed_over_jmap_writes_one_line_without_its_text() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = app(dir.path());
	let mut written = Value::Null;
	let events = run_with_capture(async {
		written = call_as_alice(
			&app,
			"VacationResponse/set",
			json!({"accountId": "alice", "update": {"singleton": {
				"isEnabled": true, "subject": "Away-Subject", "textBody": "Reply-Marker",
			}}}),
		)
		.await;
	});
	assert!(
		written[1]["updated"].get("singleton").is_some(),
		"{written}"
	);
	let audit = audit_events(&events);
	assert_eq!(audit.len(), 1, "{events:?}");
	let account = crate::log_id::account("alice");
	assert_eq!(field(audit[0], "event"), Some("vacation.changed"));
	assert_eq!(field(audit[0], "account"), Some(account.as_str()));
	assert_eq!(field(audit[0], "object"), Some("VacationResponse"));
	assert_eq!(field(audit[0], "id"), Some("singleton"));
	assert_eq!(field(audit[0], "action"), Some("updated"));
	assert_eq!(field(audit[0], "key"), Some("configured-token"));
	assert_eq!(field(audit[0], "client_ip"), Some("unknown"));
	let blob = audit_blob(&events);
	assert!(
		!blob.contains("Reply-Marker") && !blob.contains("Away-Subject"),
		"the audit carried the reply: {blob}"
	);

	// A change that names a state other than the current one writes none.
	let mut refused = Value::Null;
	let events = run_with_capture(async {
		refused = call_as_alice(
			&app,
			"VacationResponse/set",
			json!({"accountId": "alice", "ifInState": "not-the-state",
				"update": {"singleton": {"textBody": "Second-Marker"}}}),
		)
		.await;
	});
	assert_eq!(refused[0], "error", "{refused}");
	assert_eq!(refused[1]["type"], "stateMismatch", "{refused}");
	assert!(audit_events(&events).is_empty(), "{events:?}");
}
