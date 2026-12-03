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
	app_with(dir, rules, None, Vec::new())
}

/// The antispam scopes of a configuration for `example.org` with `extra`.
pub(super) fn scopes(extra: &str) -> std::sync::Arc<crate::antispam::scopes::Scopes> {
	use std::io::Write;
	let mut file = tempfile::NamedTempFile::new().expect("config file");
	writeln!(
		file,
		"hostname = \"mail.example.org\"\ndata_dir = \"/var/lib/mail\"\n\
		 domains = [\"example.org\"]\n{extra}"
	)
	.expect("write config");
	let config = crate::config::Config::load(file.path()).expect("config loads");
	std::sync::Arc::new(crate::antispam::scopes::Scopes::from_config(&config))
}

/// The app with `bob` holding `rules` and a key bound to him, `scopes` held
/// by the API, and one more account of `example.org` for each of `others`
/// with the lists beside its name.
pub(super) fn app_with(
	dir: &std::path::Path,
	rules: AddressRules,
	scopes: Option<std::sync::Arc<crate::antispam::scopes::Scopes>>,
	others: Vec<(&str, AddressRules)>,
) -> Router {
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
	for (name, rules) in std::iter::once((ACCOUNT, rules)).chain(others) {
		store
			.add(crate::directory_store::DynamicAccount {
				name: name.to_string(),
				addresses: vec![format!("{name}@example.org")],
				password_hash: crate::smtp::auth::tests::base::hash(
					crate::test_support::fixtures::password(),
				),
				rules,
				..crate::directory_store::DynamicAccount::default()
			})
			.expect("add account");
	}
	// The key is bound to the name, so it comes after the account.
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
		account_id: None,
	})
	.expect("add key");
	drop(keys);
	let mut state = crate::api::ApiState::new(
		&crate::smtp::auth::tests::base::hash(TOKEN.as_str()),
		dir.to_path_buf(),
		domains,
		store.clone(),
		FsSpool::open(dir).expect("open spool"),
	)
	.with_directory(store.handle());
	if let Some(scopes) = scopes {
		state = state.with_scopes(scopes);
	}
	router(state)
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

/// Lists that refuse mail from `bob` and admit everybody else.
pub(super) fn deny_bob() -> AddressRules {
	AddressRules {
		deny_from: vec![format!("{ACCOUNT}@example.org")],
		..AddressRules::default()
	}
}

/// Lists that accept only `partner.example` as a sender.
pub(super) fn allow_partner_senders() -> AddressRules {
	AddressRules {
		allow_from: vec!["partner.example".to_string()],
		..AddressRules::default()
	}
}

/// A scope of `bob` whose `deny_recipients` names `blocked.example`.
pub(super) const SCOPE_DENY: &str = "[[antispam_scope]]\naccount = \"bob\"\n[antispam_scope.senders]\ndeny_recipients = [\"blocked.example\"]\n";
