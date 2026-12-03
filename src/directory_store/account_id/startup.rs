//! The pass `serve` runs once at startup so that every account holds a valid
//! identifier, and the lookups the CLI and the API make.

use std::collections::HashMap;
use std::path::Path;

use super::marker;
use super::registry::{self, Registry, Source};
use super::{AccountId, reconcile};
use crate::config::Account;
use crate::directory_store::{AccountStore, DynamicAccount, DynamicFile, StoreError};

/// What [`AccountStore::assign_account_ids`] changed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct IdSummary {
	/// Accounts that held no identifier anywhere and got their first.
	pub assigned: usize,
	/// Accounts whose identifier was replaced because the copies disagreed.
	pub replaced: usize,
	/// Registry entries retired because their account is gone.
	pub retired: usize,
	/// Accounts whose `accounts.toml` row was given back the identifier the
	/// registry and the marker agree on.
	pub restored: usize,
	/// Accounts whose marker file was written because they have a mailbox
	/// directory and no marker.
	pub markers: usize,
}

impl IdSummary {
	/// Whether the pass changed anything.
	pub fn changed(&self) -> bool {
		self.assigned + self.replaced + self.retired + self.restored + self.markers > 0
	}
}

/// The identifiers the registry holds for the static accounts, read without
/// writing anything: what `account show` can tell before `serve` has run.
/// A registry that cannot be read gives none.
pub(in crate::directory_store) fn static_ids_on_disk(
	data_dir: &Path,
	static_accounts: &[Account],
) -> HashMap<String, AccountId> {
	let Ok(registry) = Registry::load(&registry::path(data_dir)) else {
		return HashMap::new();
	};
	static_accounts
		.iter()
		.filter_map(|account| {
			let entry = registry.live(Source::Static, &account.name)?;
			Some((account.name.clone(), entry.id))
		})
		.collect()
}

impl AccountStore {
	/// Tell [`crate::log_id`] which identifier each account holds, so that log
	/// lines name the account by the pseudonym of its identifier. `dynamic` is
	/// the state that was just committed or read under the lock of
	/// `accounts.toml`. Nothing happens unless this store publishes (see
	/// [`AccountStore::assign_account_ids`]).
	pub(in crate::directory_store) fn publish_ids(&self, dynamic: &[DynamicAccount]) {
		if !self
			.publishes_ids
			.load(std::sync::atomic::Ordering::Relaxed)
		{
			return;
		}
		let statics = self.static_ids.read().expect("store lock");
		let ids = dynamic
			.iter()
			.filter_map(|account| Some((account.name.clone(), account.id?)))
			.chain(statics.iter().map(|(name, id)| (name.clone(), *id)));
		crate::log_id::load_ids(ids);
	}

	/// The identifier of the account `name`, static or dynamic; `None` for an
	/// unknown name, for an account that has none yet (the server gives one
	/// at its next start), and for an account of an external directory.
	pub fn account_id(&self, name: &str) -> Option<AccountId> {
		if self.is_static(name) {
			return self.account_id_in(&[], name);
		}
		self.account_id_in(&self.dynamic.read().expect("store lock"), name)
	}

	/// [`Self::account_id`] over `dynamic`, the rows a caller already holds
	/// the lock of, which a second read of the same lock would wait on.
	pub(in crate::directory_store) fn account_id_in(
		&self,
		dynamic: &[DynamicAccount],
		name: &str,
	) -> Option<AccountId> {
		if self.is_static(name) {
			return self
				.static_ids
				.read()
				.expect("store lock")
				.get(name)
				.copied();
		}
		// A record keeps the name in lowercase and an account may be written
		// with capitals, so after the exact name the lookup ignores case.
		let found = dynamic
			.iter()
			.find(|account| account.name == name)
			.or_else(|| {
				dynamic
					.iter()
					.find(|account| account.name.eq_ignore_ascii_case(name))
			});
		if let Some(account) = found {
			return account.id;
		}
		self.static_ids
			.read()
			.expect("store lock")
			.iter()
			.find(|(held, _)| held.eq_ignore_ascii_case(name))
			.map(|(_, id)| *id)
	}

	/// Give every static and dynamic account an identifier that holds: keep
	/// the one the registry names for it when its marker file and its row in
	/// `accounts.toml` do not say otherwise, replace any other and retire what
	/// it replaces, and retire the registry entries of accounts that are gone.
	///
	/// A store that is already in order is not written. Otherwise the pass
	/// runs under the lock of `accounts.toml`: the registry is written first,
	/// then `accounts.toml`, and the markers last. An error before the
	/// registry is written leaves everything as it was; after it, the next
	/// pass repairs what is left.
	pub fn assign_account_ids(&self) -> Result<IdSummary, StoreError> {
		// The server's store publishes the identifiers; one opened for a
		// command, or in a process that never opened the pseudonym key, does not.
		self.publishes_ids.store(
			crate::log_id::enabled(),
			std::sync::atomic::Ordering::Relaxed,
		);
		let data_dir = self.data_dir().to_path_buf();
		let registry_path = registry::path(&data_dir);
		let statics: Vec<String> = self
			.static_accounts
			.iter()
			.map(|account| account.name.clone())
			.collect();
		// Look first, without the lock and without writing, so a start with
		// nothing to do leaves `accounts.toml` alone. The file is read, not
		// the in-memory mirror, which a write by another process can leave
		// older than the file.
		let mut accounts = self.accounts_on_disk()?;
		let mut registry = Registry::load(&registry_path)?;
		let looked = reconcile::run(&data_dir, &mut accounts, &statics, &mut registry);
		if !looked.summary.changed() {
			*self.static_ids.write().expect("store lock") = looked.statics;
			self.publish_ids(&accounts);
			return Ok(looked.summary);
		}
		let mut done = IdSummary::default();
		let mut ids = HashMap::new();
		self.mutate_store(|state| {
			let mut registry = Registry::load(&registry_path)?;
			let outcome = reconcile::run(&data_dir, &mut state.accounts, &statics, &mut registry);
			if outcome.summary.changed() {
				registry.save(&registry_path)?;
				marker::install_all(&data_dir, &outcome.markers);
			}
			done = outcome.summary;
			ids = outcome.statics;
			Ok(())
		})?;
		*self.static_ids.write().expect("store lock") = ids;
		// The directory the servers read was built before the identifiers of
		// the static accounts were known to the store.
		self.rebuild_directory();
		self.publish_ids(&self.dynamic.read().expect("store lock"));
		Ok(done)
	}

	/// The dynamic accounts as `accounts.toml` holds them now.
	pub(super) fn accounts_on_disk(&self) -> Result<Vec<DynamicAccount>, StoreError> {
		let text = crate::directory_store::reload_api::read_state(&self.path)?;
		// The parser's message quotes the line it stopped at, which holds an
		// account name: it is not carried into an error that reaches a log.
		let file: DynamicFile = toml::from_str(&text)
			.map_err(|_| StoreError::Invalid("accounts.toml cannot be parsed".to_string()))?;
		Ok(crate::directory_store::normalize::file(file).accounts)
	}
}
