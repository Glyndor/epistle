//! The accounts that share a tenant storage cap with an account: those whose
//! addresses are in a capped tenant's domains, and none for a tenant without a
//! cap or an address without a domain.

use std::collections::HashMap;

use crate::api::TenantLimits;
use crate::config::{Account, Tenant};
use crate::directory_store::AccountStore;

fn account(name: &str, address: &str) -> Account {
	Account {
		send: None,
		receive: None,
		display_name: None,
		name: name.to_string(),
		addresses: vec![address.to_string()],
		password_hash: Some("$argon2id$secret".to_string()),
		catch_all: Vec::new(),
		quota_bytes: None,
		forward: Vec::new(),
		forward_keep_local: true,
		allowed_protocols: None,
	}
}

fn tenant(quota_bytes: Option<u64>) -> Tenant {
	Tenant {
		name: Some("example".to_string()),
		domains: vec!["example.org".to_string()],
		quota_bytes,
		max_accounts: None,
		max_domains: None,
		submission_rate_limit_per_min: None,
		encryption_key_file: None,
		webhook: None,
	}
}

#[test]
fn the_storage_members_are_the_accounts_of_a_capped_tenants_domains() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = AccountStore::open(
		dir.path(),
		vec!["example.org".to_string(), "other.example".to_string()],
		HashMap::new(),
		vec![
			account("carol", "c@example.org"),
			account("dave", "d@other.example"),
		],
	)
	.expect("open store");
	let caller =
		|addresses: &[&str]| -> Vec<String> { addresses.iter().map(|a| a.to_string()).collect() };
	let capped = TenantLimits::from_config(&[tenant(Some(1000))]);
	let uncapped = TenantLimits::from_config(&[tenant(None)]);

	let cases = [
		(&capped, caller(&["a@example.org"]), vec!["carol"]),
		(
			&capped,
			caller(&["nodomain", "a@example.org"]),
			vec!["carol"],
		),
		(&capped, caller(&["nodomain"]), vec![]),
		(&uncapped, caller(&["a@example.org"]), vec![]),
	];
	for (limits, addresses, expected) in cases {
		assert_eq!(
			limits.storage_members(&store, &addresses),
			expected,
			"{addresses:?}"
		);
	}
}
