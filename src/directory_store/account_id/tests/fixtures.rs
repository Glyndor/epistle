//! What the tests of this module share.

use std::path::Path;

use crate::config::Account;
use crate::directory_store::account_id::registry::{self, Registry};
use crate::directory_store::{AccountId, AccountStore, DynamicAccount};

/// A static account called `name`.
pub(super) fn static_account(name: &str) -> Account {
	Account {
		send: None,
		receive: None,
		name: name.to_string(),
		addresses: vec![format!("{name}@example.org")],
		password_hash: None,
		catch_all: Vec::new(),
		quota_bytes: None,
		forward: Vec::new(),
		forward_keep_local: true,
		display_name: None,
		allowed_protocols: None,
	}
}

/// A store over `dir` that declares the static accounts `statics`.
pub(super) fn open(dir: &Path, statics: &[&str]) -> AccountStore {
	AccountStore::open(
		dir,
		vec!["example.org".to_string()],
		std::collections::HashMap::new(),
		statics.iter().map(|name| static_account(name)).collect(),
	)
	.expect("open store")
}

/// A dynamic account called `name` with one address.
pub(super) fn dynamic(name: &str) -> DynamicAccount {
	DynamicAccount {
		name: name.to_string(),
		addresses: vec![format!("{name}@example.org")],
		password_hash: "$argon2id$stub".to_string(),
		..DynamicAccount::default()
	}
}

/// The marker of the account `name`, as the file holds it.
pub(super) fn marker_text(dir: &Path, name: &str) -> String {
	std::fs::read_to_string(dir.join("accounts").join(name).join("account.id")).expect("marker")
}

/// The registry under `dir`.
pub(super) fn registry(dir: &Path) -> Registry {
	Registry::load(&registry::path(dir)).expect("registry")
}

/// Whether the registry has retired `id`.
pub(super) fn retired(dir: &Path, id: AccountId) -> bool {
	registry(dir).is_tombstoned(id)
}

/// Replace the marker of the account `name` with `text`.
pub(super) fn write_marker(dir: &Path, name: &str, text: &str) {
	std::fs::write(dir.join("accounts").join(name).join("account.id"), text).expect("write marker");
}

/// Make the directory of the account `name`, as the first delivery of mail
/// does.
pub(super) fn make_directory(dir: &Path, name: &str) {
	std::fs::create_dir_all(dir.join("accounts").join(name)).expect("account directory");
}

/// A dynamic account `bob` with a mailbox directory, added to a fresh store;
/// returns the store and the identifier it was given.
pub(super) fn with_bob(dir: &Path) -> (AccountStore, AccountId) {
	let store = open(dir, &[]);
	make_directory(dir, "bob");
	store.add(dynamic("bob")).expect("add bob");
	let id = store.account_id("bob").expect("bob has an identifier");
	(store, id)
}
