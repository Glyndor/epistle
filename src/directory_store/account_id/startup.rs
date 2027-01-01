//! The pass `serve` runs once at startup so that every account holds a valid
//! identifier, and the lookups the CLI and the API make.

use std::collections::HashMap;
use std::path::Path;

use super::marker;
use super::registry::{self, Registry, Source};
use super::{AccountId, reconcile, recover};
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

/// The dynamic accounts as the `accounts.toml` at `path` holds them; a file
/// that is not there holds none.
pub(super) fn dynamic_on_disk(path: &Path) -> Result<Vec<DynamicAccount>, StoreError> {
	let text = crate::directory_store::reload_api::read_state(path)?;
	// The parser's message quotes the line it stopped at, which holds an
	// account name: it is not carried into an error that reaches a log.
	let file: DynamicFile = toml::from_str(&text)
		.map_err(|_| StoreError::Invalid("accounts.toml cannot be parsed".to_string()))?;
	Ok(crate::directory_store::normalize::file(file).accounts)
}

impl AccountStore {
	/// Serve an account folder link only when it leads to the identifier this
	/// store holds for the name, from now on and as the accounts change.
	pub(crate) fn hold_links(&self) {
		self.holds_links
			.store(true, std::sync::atomic::Ordering::Relaxed);
		self.publish_ids(&self.dynamic.read().expect("store lock"));
	}

	/// Tell [`crate::log_id`] and the account folder links which identifier each
	/// account holds, so that log lines name the account by the pseudonym of its
	/// identifier and no link is followed to another one. `dynamic` is the state
	/// that was just committed or read under the lock of `accounts.toml`.
	/// Nothing happens unless this store does one of the two (see
	/// [`AccountStore::assign_account_ids`] and [`AccountStore::hold_links`]).
	pub(in crate::directory_store) fn publish_ids(&self, dynamic: &[DynamicAccount]) {
		let publishes = self
			.publishes_ids
			.load(std::sync::atomic::Ordering::Relaxed);
		let holds = self.holds_links.load(std::sync::atomic::Ordering::Relaxed);
		if !publishes && !holds {
			return;
		}
		let statics = self.static_ids.read().expect("store lock");
		let external = self.external_ids.read().expect("store lock");
		// Both tables keep the last identifier of a name, so the sources go
		// from the one that loses a name to the one that wins it.
		let ids: Vec<(String, AccountId)> = external
			.all()
			.chain(
				dynamic
					.iter()
					.filter_map(|account| Some((account.name.clone(), account.id?))),
			)
			.chain(statics.iter().map(|(name, id)| (name.clone(), *id)))
			.collect();
		if holds {
			crate::util::path_component::hold_identifiers(
				self.data_dir(),
				ids.iter().map(|(name, id)| (name.clone(), id.to_string())),
			);
		}
		if publishes {
			crate::log_id::load_ids(ids);
		}
	}

	/// Record that some account may be missing from
	/// [`Self::accounts_with_ids`]: an identifier could not be assigned or
	/// recorded, or a load of a directory came back short. It stays recorded
	/// while the process runs.
	pub fn note_ids_incomplete(&self) {
		self.ids_incomplete
			.store(true, std::sync::atomic::Ordering::Relaxed);
	}

	/// Whether nothing recorded that an account may be missing from
	/// [`Self::accounts_with_ids`].
	pub fn ids_complete(&self) -> bool {
		!self
			.ids_incomplete
			.load(std::sync::atomic::Ordering::Relaxed)
	}

	/// Every account that holds an identifier now, by name: the static, the
	/// dynamic and the ones the SQL and LDAP directories list. A name that
	/// two sources hold appears once, with the identifier of the one that wins
	/// it.
	pub fn accounts_with_ids(&self) -> Vec<(String, AccountId)> {
		let dynamic = self.dynamic.read().expect("store lock");
		let statics = self.static_ids.read().expect("store lock");
		let external = self.external_ids.read().expect("store lock");
		external
			.all()
			.chain(
				dynamic
					.iter()
					.filter_map(|account| Some((account.name.clone(), account.id?))),
			)
			.chain(statics.iter().map(|(name, id)| (name.clone(), *id)))
			.collect::<HashMap<_, _>>()
			.into_iter()
			.collect()
	}

	/// Whether the static configuration or `accounts.toml` holds an account
	/// called `name`, with an identifier or without one.
	pub(crate) fn holds_account(&self, name: &str) -> bool {
		let dynamic = self.dynamic.read().expect("store lock");
		self.is_static(name) || dynamic.iter().any(|account| account.name == name)
	}

	/// Whether [`Self::accounts_with_ids`] would list `id`, asked without
	/// copying the accounts.
	pub fn holds_id(&self, id: AccountId) -> bool {
		let dynamic = self.dynamic.read().expect("store lock");
		let statics = self.static_ids.read().expect("store lock");
		let external = self.external_ids.read().expect("store lock");
		statics.values().any(|held| *held == id)
			|| dynamic
				.iter()
				.any(|account| account.id == Some(id) && !statics.contains_key(&account.name))
			|| external.holds(id, |name| {
				statics.contains_key(name)
					|| dynamic
						.iter()
						.any(|account| account.name == name && account.id.is_some())
			})
	}

	/// The identifier of the account `name`, static, dynamic or listed by the
	/// SQL or LDAP directory; `None` for an unknown name and for an account
	/// that has none yet (the server gives one at its next start, or at the
	/// load of the directory that lists it).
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
		if let Some(account) = dynamic.iter().find(|account| account.name == name) {
			return account.id;
		}
		// An account of an external directory called exactly `name` is not the
		// dynamic one that differs from it by case.
		if let Some(id) = self.external_ids.read().expect("store lock").exact(name) {
			return Some(id);
		}
		// A record keeps the name in lowercase and an account may be written
		// with capitals, so after the exact name the lookup ignores case.
		if let Some(account) = dynamic
			.iter()
			.find(|account| account.name.eq_ignore_ascii_case(name))
		{
			return account.id;
		}
		let folded = self
			.static_ids
			.read()
			.expect("store lock")
			.iter()
			.find(|(held, _)| held.eq_ignore_ascii_case(name))
			.map(|(_, id)| *id);
		folded.or_else(|| self.external_ids.read().expect("store lock").folded(name))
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
		// From here on the loads of the SQL and LDAP directories settle the
		// identifiers of the accounts they list.
		self.keeps_external_ids
			.store(true, std::sync::atomic::Ordering::Relaxed);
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
		recover::mark_external_retired(&data_dir);
		let mut accounts = self.accounts_on_disk()?;
		let mut registry = Registry::load(&registry_path)?;
		let looked = reconcile::run(&data_dir, &mut accounts, &statics, &mut registry);
		if !looked.summary.changed() {
			recover::mark_retired(&data_dir, &registry);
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
				recover::mark_retired(&data_dir, &registry);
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
		dynamic_on_disk(&self.path)
	}
}
