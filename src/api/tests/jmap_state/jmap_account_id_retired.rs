//! A call that names an account by identifier acts on the account that holds
//! that identifier when the call runs, not on whichever account has its name
//! by then.

use super::base::{TOKEN, request_with_body};
use super::jmap_account_id::app_with_store;
use axum::Router;
use axum::http::StatusCode;
use serde_json::{Value, json};

/// The first method response of `method` called with `args`.
async fn call(app: &Router, method: &str, args: Value) -> Value {
	let req = json!({ "methodCalls": [[method, args, "c1"]] });
	let (status, body) =
		request_with_body(app, "POST", "/jmap/api", Some(TOKEN.as_str()), Some(req)).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	body["methodResponses"][0].clone()
}

fn bob() -> crate::directory_store::DynamicAccount {
	crate::directory_store::DynamicAccount {
		name: "bob".to_string(),
		addresses: vec!["bob@example.org".to_string()],
		password_hash: "$argon2id$stub".to_string(),
		..crate::directory_store::DynamicAccount::default()
	}
}

#[tokio::test]
async fn jmap_retired_uuid_cannot_destroy_recreated_mailbox() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, retired, store) = app_with_store(dir.path());
	let data = dir.path().to_path_buf();
	// Between the identifier being read as `bob` and the call running, the
	// account is removed and another is made under the same name, with a
	// mailbox of its own.
	let replaced = store.clone();
	let made = data.clone();
	crate::api::jmap::before_hold_for_tests(move || {
		replaced.remove("bob").expect("remove bob");
		replaced.add(bob()).expect("make bob again");
		crate::imap::mailbox::create(&made, "bob", "Projects").expect("create Projects");
	});
	let reply = call(
		&app,
		"Mailbox/set",
		json!({"accountId": retired, "destroy": ["Projects"]}),
	)
	.await;
	assert_eq!(reply[0], "error", "{reply}");
	assert_eq!(reply[1]["type"], "accountNotFound", "{reply}");
	assert!(
		crate::imap::mailbox::exists(&data, "bob", "Projects"),
		"the mailbox of the account that holds the name was destroyed"
	);
	let current = store.account_id("bob").expect("the new bob holds an id");
	assert_ne!(current.to_string(), retired);
}

#[tokio::test]
async fn jmap_current_uuid_still_destroys_its_mailbox() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, id, _store) = app_with_store(dir.path());
	crate::imap::mailbox::create(dir.path(), "bob", "Projects").expect("create Projects");
	let reply = call(
		&app,
		"Mailbox/set",
		json!({"accountId": id, "destroy": ["Projects"]}),
	)
	.await;
	assert_eq!(reply[0], "Mailbox/set", "{reply}");
	assert_eq!(reply[1]["destroyed"], json!(["Projects"]), "{reply}");
	assert_eq!(reply[1]["accountId"], id.as_str());
	assert!(!crate::imap::mailbox::exists(dir.path(), "bob", "Projects"));
}

#[tokio::test]
async fn jmap_vacation_by_uuid_does_not_wait_for_its_own_hold() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, id, _store) = app_with_store(dir.path());
	std::fs::create_dir_all(dir.path().join("accounts/bob")).expect("mailbox directory");
	let reply = call(&app, "VacationResponse/get", json!({"accountId": id})).await;
	assert_eq!(reply[0], "VacationResponse/get", "{reply}");
	assert_eq!(reply[1]["accountId"], id.as_str());
}
