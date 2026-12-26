//! A create or a copy against a remote store waits for the listings its usage
//! is checked against, for one deadline at most, and a tenant cap counts the
//! usage of the accounts that share it.

use std::sync::Arc;

use axum::Router;
use serde_json::{Value, json};

use super::{QUOTA, call, create_in, remote, state};
use crate::api::{TenantLimits, router};
use crate::config::Tenant;
use crate::directory_store::DynamicAccount;
use crate::imap::mailbox;
use crate::storage::MessageCrypto;
use crate::storage::blob_usage::FIRST_LISTING_WAIT;
use crate::test_support::fixtures;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_create_waits_for_the_first_listing_of_its_account() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = router(state(dir.path(), remote(true, true), QUOTA));

	let (_, answer) = call(&app, vec![create_in("alice")]).await;

	assert!(
		answer["methodResponses"][0][1]["created"]["e"]["id"].is_string(),
		"{answer}"
	);
}

#[tokio::test(start_paused = true)]
async fn a_request_naming_25_accounts_waits_for_one_deadline_at_most() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = state(dir.path(), remote(false, true), QUOTA);
	for i in 0..25 {
		state
			.store()
			.add(DynamicAccount {
				name: format!("acct{i:02}"),
				addresses: vec![format!("acct{i:02}@example.org")],
				password_hash: crate::smtp::auth::hash_password(fixtures::password())
					.expect("hash"),
				..DynamicAccount::default()
			})
			.expect("add account");
	}
	let app = router(state);
	let calls: Vec<Value> = (0..25)
		.map(|i| {
			let account = format!("acct{i:02}");
			json!(["Email/set", {"accountId": account, "create": {"e": {
				"mailboxIds": {"INBOX": true},
				"from": [{"email": format!("acct{i:02}@example.org")}],
				"subject": "s",
			}}}, format!("c{i}")])
		})
		.collect();

	let started = tokio::time::Instant::now();
	let (_, answer) = call(&app, calls).await;
	let waited = started.elapsed();

	assert!(
		waited < FIRST_LISTING_WAIT * 2,
		"the request waited {waited:?}: {answer}"
	);
}

#[tokio::test(start_paused = true)]
async fn a_create_in_an_account_under_a_tenant_cap_waits_for_the_usage_of_the_tenant() {
	let dir = tempfile::tempdir().expect("tempdir");
	let limits = TenantLimits::from_config(&[Tenant {
		name: Some("example".to_string()),
		domains: vec!["example.org".to_string()],
		quota_bytes: Some(1000),
		max_accounts: None,
		max_domains: None,
		submission_rate_limit_per_min: None,
		encryption_key_file: None,
		webhook: None,
	}]);
	// No account has a quota of its own: only the tenant cap is in force for bob.
	let state = state(dir.path(), remote(false, true), 0).with_tenant_limits(Arc::new(limits));
	state
		.store()
		.add(DynamicAccount {
			name: "bob".to_string(),
			addresses: vec!["bob@example.org".to_string()],
			password_hash: crate::smtp::auth::hash_password(fixtures::password()).expect("hash"),
			..DynamicAccount::default()
		})
		.expect("add bob");
	let app: Router = router(state);

	let (_, answer) = call(&app, vec![create_in("bob")]).await;

	assert_eq!(
		answer["methodResponses"][0][1]["notCreated"]["e"]["type"], "serverUnavailable",
		"{answer}"
	);
}

#[tokio::test(start_paused = true)]
async fn a_copy_into_an_account_whose_usage_is_not_known_destroys_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = router(state(dir.path(), remote(false, true), QUOTA));
	let original = mailbox::append(
		dir.path(),
		"alice",
		"INBOX",
		&[],
		b"Subject: kept\r\n\r\nbody\r\n",
		&MessageCrypto::disabled(),
	)
	.expect("append")
	.to_string();
	let copy = json!(["Email/copy", {
		"accountId": "alice",
		"fromAccountId": "alice",
		"onSuccessDestroyOriginal": true,
		"create": {"c1": {"id": original, "mailboxIds": {"INBOX": true}}},
	}, "c1"]);

	let (_, answer) = call(&app, vec![copy]).await;

	let reply = &answer["methodResponses"][0][1];
	assert_eq!(
		reply["notCreated"]["c1"]["type"], "serverUnavailable",
		"{answer}"
	);
	assert_eq!(reply["destroyed"], json!([]), "{answer}");
	let inbox = mailbox::Snapshot::open(dir.path(), "alice", "INBOX", &MessageCrypto::disabled())
		.expect("snapshot")
		.messages()
		.count();
	assert_eq!(inbox, 1, "the original is still in the Inbox");
}
