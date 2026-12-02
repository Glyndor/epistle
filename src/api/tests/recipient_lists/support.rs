//! One dynamic account, `bob`, with lists, and a key bound to it.

use axum::Router;

use super::super::base::TOKEN;
use super::super::router;
use crate::address_rules::AddressRules;
use crate::storage::FsSpool;

pub(super) const ACCOUNT: &str = "bob";

/// The secret of the key bound to `bob`.
pub(super) fn secret() -> String {
	format!("{ACCOUNT}-secret")
}

/// The app, with `bob` holding `rules` and a key bound to him.
pub(super) fn app(dir: &std::path::Path, rules: AddressRules) -> Router {
	let mut keys = crate::api::ApiKeyStore::open(dir).expect("open key store");
	keys.add(crate::api::api_keys::ApiKey {
		grants: Vec::new(),
		label: "bob-only".to_string(),
		hash: crate::api::api_keys::sha256_hash(&secret()),
		expires_at: None,
		ip_cidr: None,
		scopes: ["read", "write", "send"].map(str::to_string).to_vec(),
		domains: Vec::new(),
		account: Some(ACCOUNT.to_string()),
		auto_submitted: false,
	})
	.expect("add key");
	drop(keys);
	let domains = vec!["example.org".to_string()];
	let store = std::sync::Arc::new(
		crate::directory_store::AccountStore::open(
			dir,
			domains.clone(),
			std::collections::HashMap::new(),
			Vec::new(),
		)
		.expect("open store"),
	);
	store
		.add(crate::directory_store::DynamicAccount {
			name: ACCOUNT.to_string(),
			addresses: vec![format!("{ACCOUNT}@example.org")],
			password_hash: crate::smtp::auth::tests::base::hash(
				crate::test_support::fixtures::password(),
			),
			rules,
			..crate::directory_store::DynamicAccount::default()
		})
		.expect("add account");
	router(
		crate::api::ApiState::new(
			&crate::smtp::auth::tests::base::hash(TOKEN.as_str()),
			dir.to_path_buf(),
			domains,
			store.clone(),
			FsSpool::open(dir).expect("open spool"),
		)
		.with_directory(store.handle()),
	)
}

/// Lists that forbid `blocked.example` and admit the rest.
pub(super) fn deny_blocked() -> AddressRules {
	AddressRules {
		deny_to: vec!["blocked.example".to_string()],
		..AddressRules::default()
	}
}

/// Lists that admit only `partner.example`.
pub(super) fn allow_partner() -> AddressRules {
	AddressRules {
		allow_to: vec!["partner.example".to_string()],
		..AddressRules::default()
	}
}
