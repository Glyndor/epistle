//! The pass `serve` runs once at start, after the SQL and LDAP directories are
//! loaded, so that the records that predate the account identifier get the one
//! their account holds now.
//!
//! Each store is filled apart from the others: a store that cannot be read or
//! written stops its own pass, is logged, and the rest go on. A record that
//! already holds an identifier is never touched, an account that has no
//! identifier gives none, and no identifier is issued here: the ones the
//! accounts already hold are the only ones written. A store with nothing to
//! fill is not written, so a start after the first changes nothing.

use std::path::Path;
use std::sync::Arc;

use crate::config::Config;
use crate::directory_store::{AccountStore, StoreError};
use crate::storage::blob_backend::{OwnershipFill, RetiredCheck};
use crate::storage::{DeliveryLog, FsSpool, MessageCrypto};

/// Fill the records of every store, off the async runtime: the passes take
/// file locks and read whole files.
///
/// The credentials are filled before this returns, because the API keys are
/// read from their file right after. The queue, the vacation settings and the
/// delivery log are filled in the background: they are read one record at a
/// time, under their own locks, and the delivery log can take a while. So is
/// the identifier of the holder of each stored blob; a failure is logged there.
/// What is returned stops that last pass when it is dropped.
pub(super) async fn run(
	config: &Config,
	store: &Arc<AccountStore>,
	crypto: &MessageCrypto,
) -> Option<OwnershipFill> {
	let credentials = {
		let store = Arc::clone(store);
		let data_dir = config.data_dir.clone();
		move || fill_credentials(&store, &data_dir)
	};
	if tokio::task::spawn_blocking(credentials).await.is_err() {
		tracing::error!(
			"the pass that gives the credentials the identifier of their account failed"
		);
	}
	let records = {
		let store = Arc::clone(store);
		let data_dir = config.data_dir.clone();
		let log_days = config.delivery_log_days();
		let crypto = crypto.clone();
		move || fill_records(&store, &data_dir, log_days, crypto)
	};
	drop(tokio::task::spawn_blocking(records));
	crate::storage::blob_backend::spawn_ownership_fill(
		&config.data_dir,
		config.storage.as_ref().and_then(|s| s.blobs.as_ref()),
		store.accounts_with_ids(),
		store.ids_complete(),
		retired_check(store),
	)
}

/// Asks the accounts as they are now whether a partition marker is left over:
/// no account holds `retired` and `name` is still the account `present`.
fn retired_check(store: &Arc<AccountStore>) -> Arc<RetiredCheck> {
	let store = Arc::clone(store);
	Arc::new(move |name, retired, present| {
		store.account_id(name) == Some(present) && !store.holds_id(retired) && store.ids_complete()
	})
}

/// The app passwords, the API keys and the masked addresses.
fn fill_credentials(store: &AccountStore, data_dir: &Path) {
	report(
		"app passwords",
		store.fill_app_password_ids().map_err(store_reason),
	);
	report(
		"API keys",
		crate::api::api_keys::ApiKeyStore::open(data_dir)
			.and_then(|mut keys| keys.fill_account_ids(|name| store.account_id(name)))
			.map_err(io_reason),
	);
	report(
		"masked addresses",
		store.fill_masked_owner_ids().map_err(store_reason),
	);
	report(
		"evidence policy",
		fill_evidence_policy(store, data_dir).map_err(io_reason),
	);
}

/// The retention rules of the accounts that hold an identifier: a rule whose
/// account has one and that has none gets it, so that the rule of an account
/// that took a name does not apply to it.
fn fill_evidence_policy(store: &AccountStore, data_dir: &Path) -> std::io::Result<usize> {
	let root = crate::evidence::service::root_of(data_dir);
	crate::evidence::policy::fill_account_ids(&root, |name| store.account_id(name))
}

/// The queue entries, the vacation settings and the delivery log.
fn fill_records(store: &AccountStore, data_dir: &Path, log_days: u64, crypto: MessageCrypto) {
	let id_of = |name: &str| store.account_id(name);
	report(
		"queue entries",
		FsSpool::open_with_crypto(data_dir, crypto)
			.and_then(|spool| spool.fill_account_ids(id_of))
			.map_err(io_reason),
	);
	report(
		"vacation settings",
		fill_vacations(store, data_dir).map_err(io_reason),
	);
	if log_days > 0 {
		let log = DeliveryLog::open(data_dir, log_days);
		let now = crate::storage::delivery_log::now_epoch();
		report(
			"delivery log",
			log.fill_account_ids(id_of, now).map_err(io_reason),
		);
	}
}

/// The vacation setting of every account that holds an identifier and has a
/// setting without one.
fn fill_vacations(store: &AccountStore, data_dir: &Path) -> std::io::Result<usize> {
	let mut accounts = store.accounts_with_ids();
	accounts.sort_by(|left, right| left.0.cmp(&right.0));
	let mut filled = 0;
	for (name, id) in accounts {
		if crate::util::path_component::AccountName::new(&name).is_err() {
			continue;
		}
		if crate::storage::vacation_store::fill_account_id(data_dir, &name, id)? {
			filled += 1;
		}
	}
	Ok(filled)
}

/// Log what a store's pass did. The reason is a fixed phrase: the text of a
/// parser error quotes the file, which holds account names.
fn report(store: &str, result: Result<usize, String>) {
	match result {
		Ok(0) => {}
		Ok(filled) => tracing::info!(store, filled, "records got the identifier of their account"),
		Err(reason) => tracing::error!(
			store,
			reason = %reason,
			"the records of this store could not be given the identifier of their account; the pass for it stopped and will run again at the next start"
		),
	}
}

fn io_reason(error: std::io::Error) -> String {
	error.kind().to_string()
}

fn store_reason(error: StoreError) -> String {
	match error {
		StoreError::Io(error) => io_reason(error),
		_ => "the file cannot be read".to_string(),
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::directory_store::DynamicAccount;
	use crate::storage::vacation_store::VacationSetting;

	fn store_with_account(dir: &Path) -> AccountStore {
		let store = AccountStore::open(
			dir,
			vec!["example.org".to_string()],
			std::collections::HashMap::new(),
			Vec::new(),
		)
		.expect("open");
		store
			.add(DynamicAccount {
				name: "fillbob".to_string(),
				addresses: vec!["fillbob@example.org".to_string()],
				password_hash: "$argon2id$stub".to_string(),
				..DynamicAccount::default()
			})
			.expect("add");
		store
	}

	#[test]
	fn every_store_is_filled_and_one_that_cannot_be_read_does_not_stop_the_rest() {
		let dir = tempfile::tempdir().expect("tempdir");
		let store = store_with_account(dir.path());
		let id = store.account_id("fillbob").expect("identifier");
		let setting = VacationSetting {
			is_enabled: true,
			text_body: Some("Away.".to_string()),
			..VacationSetting::disabled()
		};
		crate::storage::vacation_store::write(dir.path(), "fillbob", &setting).expect("vacation");
		std::fs::write(
			dir.path().join("app_passwords.toml"),
			"[[accounts.fillbob.passwords]]\nlabel = \"phone\"\nhash = \"$argon2id$stub\"\n",
		)
		.expect("app passwords");
		std::fs::write(dir.path().join("api_keys.toml"), "this is [not toml").expect("keys");

		fill_credentials(&store, dir.path());
		fill_records(&store, dir.path(), 0, MessageCrypto::disabled());

		let passwords =
			std::fs::read_to_string(dir.path().join("app_passwords.toml")).expect("file");
		assert!(
			passwords.contains(&id.to_string()),
			"the application passwords were not filled"
		);
		let vacation =
			crate::storage::vacation_store::vacation_file(dir.path(), "fillbob").expect("path");
		let vacation = std::fs::read_to_string(vacation).expect("file");
		assert!(
			vacation.contains(&id.to_string()),
			"the vacation setting was not filled"
		);
		assert_eq!(
			std::fs::read_to_string(dir.path().join("api_keys.toml")).expect("file"),
			"this is [not toml",
			"the store that cannot be read is left as it is"
		);
	}

	#[test]
	fn an_account_created_after_the_snapshot_is_not_retired() {
		let dir = tempfile::tempdir().expect("tempdir");
		let store = Arc::new(store_with_account(dir.path()));
		let present = store.account_id("fillbob").expect("identifier");
		let snapshot = store.accounts_with_ids();
		let check = retired_check(&store);
		assert!(check(
			"fillbob",
			crate::directory_store::AccountId::new(),
			present
		));
		store
			.add(DynamicAccount {
				name: "fillcarol".to_string(),
				addresses: vec!["fillcarol@example.org".to_string()],
				password_hash: "$argon2id$stub".to_string(),
				..DynamicAccount::default()
			})
			.expect("add");
		let created = store.account_id("fillcarol").expect("identifier");
		assert!(snapshot.iter().all(|(_, id)| *id != created));

		assert!(store.holds_id(created));
		assert!(!check("fillbob", created, present));
		assert!(!check(
			"fillbob",
			crate::directory_store::AccountId::new(),
			created
		));
		store.remove("fillcarol").expect("remove");
		assert!(!store.holds_id(created));
		assert!(check("fillbob", created, present));
		store.note_ids_incomplete();
		assert!(!check("fillbob", created, present));
	}

	#[test]
	fn a_second_pass_changes_nothing() {
		let dir = tempfile::tempdir().expect("tempdir");
		let store = store_with_account(dir.path());
		std::fs::write(
			dir.path().join("app_passwords.toml"),
			"[[accounts.fillbob.passwords]]\nlabel = \"phone\"\nhash = \"$argon2id$stub\"\n",
		)
		.expect("app passwords");
		fill_credentials(&store, dir.path());
		let written = std::fs::read_to_string(dir.path().join("app_passwords.toml")).expect("file");
		fill_credentials(&store, dir.path());
		assert_eq!(
			std::fs::read_to_string(dir.path().join("app_passwords.toml")).expect("file"),
			written
		);
	}

	#[test]
	fn the_retention_rules_of_an_account_get_the_identifier_it_holds() {
		let dir = tempfile::tempdir().expect("tempdir");
		let store = store_with_account(dir.path());
		let id = store.account_id("fillbob").expect("identifier");
		let root = crate::evidence::service::root_of(dir.path());
		let policy = crate::evidence::policy::Policy {
			rules: vec![crate::evidence::policy::Rule {
				scope: crate::evidence::policy::Scope::Account("fillbob".into()),
				class: None,
				account_id: None,
				mode: crate::evidence::policy::Mode::Full,
				days: 30,
			}],
		};
		crate::evidence::policy::save(&root, &policy).expect("save");

		fill_credentials(&store, dir.path());

		let left = crate::evidence::policy::load(&root).expect("load");
		assert_eq!(
			left.rules[0].account_id,
			Some(id),
			"the rule of an account with an identifier holds it"
		);
	}
}
