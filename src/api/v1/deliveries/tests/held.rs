//! The records of a name are judged against the account that holds the name
//! when the read runs, not against the account the reach was taken from.

use std::collections::{BTreeMap, HashMap};

use super::super::{Scope, match_filters};
use crate::api::Principal;
use crate::api::api_keys::ApiKey;
use crate::api::tests::base::test_state;
use crate::directory_store::DynamicAccount;
use crate::storage::{DEFAULT_DELIVERY_LOG_DAYS, DeliveryOutcome, DeliveryRecord};

/// A dynamic account: the static `alice` of the fixture cannot be removed,
/// so the name that is replaced is `dana`.
fn dana() -> DynamicAccount {
	DynamicAccount {
		name: "dana".to_string(),
		addresses: vec!["dana@example.org".to_string()],
		password_hash: "$argon2id$stub".to_string(),
		..DynamicAccount::default()
	}
}

fn record_from_dana() -> DeliveryRecord {
	DeliveryRecord {
		time: 1_700_000_000,
		spool_id: uuid::Uuid::now_v7(),
		account: Some("dana".into()),
		from: "dana@example.org".into(),
		recipient: "someone@elsewhere.example".into(),
		outcome: DeliveryOutcome::Delivered,
		remote: None,
		reply: None,
		attempt: 1,
		extra: BTreeMap::new(),
		class: Default::default(),
	}
}

/// A key bound to the `dana` that held `id`.
fn key_of_dana(id: crate::directory_store::AccountId) -> ApiKey {
	ApiKey {
		label: "dana".to_string(),
		hash: crate::api::api_keys::sha256_hash("dana-secret"),
		expires_at: None,
		ip_cidr: None,
		scopes: vec!["read".to_string()],
		grants: Vec::new(),
		domains: Vec::new(),
		account: Some("dana".to_string()),
		account_id: Some(id),
		auto_submitted: false,
	}
}

#[test]
fn the_reach_is_one_reading_that_judges_without_the_lock_or_the_store() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = test_state(dir.path(), 0).with_delivery_log_days(DEFAULT_DELIVERY_LOG_DAYS);
	let store = state.store();
	store.add(dana()).expect("make dana");
	store.assign_account_ids().expect("identifiers");
	let id = store.account_id("dana").expect("dana holds an identifier");
	let caller = Principal::of_key(&key_of_dana(id), None);
	let held = store.hold_accounts_bounded().expect("hold accounts");
	let scope = Scope::for_principal(&held, &caller);
	drop(held);
	// Every account reached is in the map with its identifier, and no other.
	let Scope::Tenant { reachable, .. } = &scope else {
		panic!("a bound key is not an administrator");
	};
	assert_eq!(reachable, &HashMap::from([("dana".to_string(), Some(id))]));
	// The store changing afterwards changes nothing about this request.
	store.remove("dana").expect("remove dana");
	let mut record = record_from_dana();
	let mut found = 0;
	for turn in 0..200 {
		record.account = Some(if turn % 2 == 0 {
			"dana".to_string()
		} else {
			format!("other{turn}")
		});
		found += u32::from(match_filters(
			(&record, None),
			&scope,
			None,
			None,
			(None, None),
			None,
		));
	}
	assert_eq!(found, 100);
}

#[test]
fn a_name_replaced_after_the_reach_was_taken_hands_nothing_over() {
	let dir = tempfile::tempdir().expect("tempdir");
	let state = test_state(dir.path(), 0).with_delivery_log_days(DEFAULT_DELIVERY_LOG_DAYS);
	let store = state.store();
	store.add(dana()).expect("make dana");
	store.assign_account_ids().expect("identifiers");
	let old = store.account_id("dana").expect("dana holds an identifier");
	// The caller's key was made while the first `dana` held the name.
	let caller = Principal::of_key(&key_of_dana(old), None);
	// The name changes hands before the read.
	store.remove("dana").expect("remove dana");
	crate::directory_store::trace::purge(dir.path(), "dana").expect("purge dana");
	store.add(dana()).expect("make dana again");
	store.assign_account_ids().expect("identifiers again");
	let current = store
		.account_id("dana")
		.expect("the new dana holds an identifier");
	assert_ne!(old, current, "the replacement must hold a new identifier");
	let held = store.hold_accounts_bounded().expect("hold accounts");
	let scope = Scope::for_principal(&held, &caller);
	drop(held);
	let record = record_from_dana();

	// The record was written by the old holder: it stays hidden.
	assert!(!match_filters(
		(&record, Some(old)),
		&scope,
		None,
		None,
		(None, None),
		None,
	));
	// The replacement account's records are not the old caller's either.
	assert!(!match_filters(
		(&record, Some(current)),
		&scope,
		None,
		None,
		(None, None),
		None,
	));
}
