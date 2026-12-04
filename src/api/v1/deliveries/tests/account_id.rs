//! A restricted key sees the records of the account that holds a name now,
//! not those of an earlier account of the same name.

use std::collections::BTreeMap;

use crate::api::router;
use crate::api::tests::base::{TOKEN, request, test_state};
use crate::directory_store::AccountId;
use crate::storage::{DEFAULT_DELIVERY_LOG_DAYS, DeliveryLog, DeliveryOutcome, DeliveryRecord};

fn record_to(recipient: &str) -> DeliveryRecord {
	DeliveryRecord {
		time: 1_700_000_000,
		spool_id: uuid::Uuid::now_v7(),
		account: Some("alice".into()),
		from: "alice".into(),
		recipient: recipient.into(),
		outcome: DeliveryOutcome::Delivered,
		remote: None,
		reply: None,
		attempt: 1,
		extra: BTreeMap::new(),
		class: Default::default(),
	}
}

fn recipients(body: &serde_json::Value) -> Vec<String> {
	let mut found: Vec<String> = body["entries"]
		.as_array()
		.expect("entries")
		.iter()
		.map(|entry| entry["recipient"].as_str().expect("recipient").to_string())
		.collect();
	found.sort();
	found
}

#[tokio::test]
async fn a_name_that_changed_hands_does_not_hand_its_records_over() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut keys = crate::api::ApiKeyStore::open(dir.path()).expect("open key store");
	keys.add(crate::api::api_keys::ApiKey {
		grants: Vec::new(),
		label: "alice-only".into(),
		hash: crate::api::api_keys::sha256_hash("alice-secret"),
		expires_at: None,
		ip_cidr: None,
		scopes: ["read", "write", "send", "scim"]
			.iter()
			.map(|scope| scope.to_string())
			.collect(),
		domains: Vec::new(),
		account: Some("alice".into()),
		auto_submitted: false,
		account_id: None,
	})
	.expect("add key");
	drop(keys);
	let state = test_state(dir.path(), 0).with_delivery_log_days(DEFAULT_DELIVERY_LOG_DAYS);
	state.store().assign_account_ids().expect("identifiers");
	let current = state
		.store()
		.account_id("alice")
		.expect("alice holds an identifier");
	let log = DeliveryLog::open(dir.path(), DEFAULT_DELIVERY_LOG_DAYS);
	log.append_stamped(
		&record_to("earlier@elsewhere.example"),
		Some(AccountId::new()),
	)
	.expect("append");
	log.append_stamped(&record_to("present@elsewhere.example"), Some(current))
		.expect("append");
	log.append_stamped(&record_to("legacy@elsewhere.example"), None)
		.expect("append");
	let app = router(state);

	let (status, body) = request(&app, "GET", "/api/v1/deliveries", Some("alice-secret")).await;
	assert_eq!(status, axum::http::StatusCode::OK);
	assert_eq!(
		recipients(&body),
		["legacy@elsewhere.example", "present@elsewhere.example"],
		"the earlier account's record is not the key's"
	);

	let (status, body) = request(&app, "GET", "/api/v1/deliveries", Some(TOKEN.as_str())).await;
	assert_eq!(status, axum::http::StatusCode::OK);
	assert_eq!(recipients(&body).len(), 3, "an admin still sees them all");
}
