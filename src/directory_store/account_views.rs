//! Account-lookup helpers on [`AccountStore`].
//!
//! Sibling so the primary `AccountStore` impl stays under the per-file
//! line budget. The methods here are the cheap lookups the CLI uses
//! before mutating anything: `account_known` is the gate the
//! destructive commands share, and `static_view` is the read path
//! `account show` uses to render the public view of a static account.
//! [`HeldAccounts`] is the lookup for a write that has to stay true of the
//! accounts until it is on disk.

use super::{AccountStore, DynamicFile, StoreError};
use crate::config::Account;
use crate::storage::lock::FileLock;
use crate::storage::locked::lock_path;

/// The accounts held still, from [`AccountStore::hold_accounts`]: until this
/// is dropped no write, in this process or another, changes or removes a
/// dynamic account, or reserves one for removal.
pub struct HeldAccounts<'a> {
	store: &'a AccountStore,
	file: DynamicFile,
	_lock: FileLock,
}

impl HeldAccounts<'_> {
	/// The addresses of the account `name`, static or dynamic, as
	/// `accounts.toml` has them now; `None` when there is no such account.
	pub fn addresses_of(&self, name: &str) -> Option<Vec<String>> {
		self.store
			.static_view(name)
			.map(|account| account.addresses.clone())
			.or_else(|| {
				self.file
					.accounts
					.iter()
					.find(|account| account.name == name)
					.map(|account| account.addresses.clone())
			})
	}

	/// The identifier of the account `name` as the store has it now, for a
	/// static, dynamic, SQL or LDAP account alike, read from `accounts.toml`
	/// and the external identifiers kept beside it; `None` when the account
	/// has none (an external account whose identifier could not be registered).
	pub fn id_of(&self, name: &str) -> Option<super::AccountId> {
		self.store.account_id_in(&self.file.accounts, name)
	}

	/// Whether a removal of the account `name` has reserved it and has not
	/// ended, also one that stopped half way and waits to be run again. What
	/// is bound to the name from then on would outlive the account.
	pub fn removal_pending(&self, name: &str) -> bool {
		self.file.removals.contains_key(name)
	}
}

impl AccountStore {
	/// Take the lock the account writers take and read `accounts.toml` under
	/// it, for a write elsewhere that names an account. The running directory
	/// is not touched.
	///
	/// Lock order: `domains.toml`, then `accounts.toml`, then
	/// `api_keys.toml`. A thread that holds one of these locks takes only the
	/// ones after it, so this must not be called while the lock of
	/// `api_keys.toml` is held. Nor may the holder call an account writer or
	/// [`Self::reload_accounts`]: each takes this same lock again and would
	/// wait for itself.
	pub fn hold_accounts(&self) -> Result<HeldAccounts<'_>, StoreError> {
		let lock = FileLock::acquire(&lock_path(&self.path))?;
		let text = super::reload_api::read_state(&self.path)?;
		let parsed: DynamicFile = toml::from_str(&text).map_err(|error| {
			StoreError::Invalid(crate::storage::unparsable::unparsable(
				"accounts.toml",
				crate::storage::unparsable::toml_place(&text, &error),
			))
		})?;
		Ok(HeldAccounts {
			store: self,
			file: super::normalize::file(parsed),
			_lock: lock,
		})
	}

	/// True when `name` exists in either the static `[accounts]` table
	/// or the dynamic store. Used by the CLI to refuse destructive
	/// commands against a name nobody owns, before any side effect
	/// (password read, file write) runs.
	pub fn account_known(&self, name: &str) -> bool {
		if self.is_static(name) {
			return true;
		}
		self.dynamic
			.read()
			.expect("store lock")
			.iter()
			.any(|account| account.name == name)
	}

	/// The static `[accounts]` row for `name`, when one exists. Read by
	/// `account show` to render the public view of a static account;
	/// mutators never touch this path (the `Account` shape is
	/// different on purpose, so the loader is the only writer).
	pub fn static_view(&self, name: &str) -> Option<&Account> {
		self.static_accounts
			.iter()
			.find(|account| account.name == name)
	}

	/// The name and addresses of every account the SQL or LDAP backend
	/// loaded. Kept apart from [`Self::account_views`], which the listings
	/// and counters use, so they do not change.
	pub(crate) fn directory_account_views(&self) -> Vec<(String, Vec<String>)> {
		let sql = self.sql_accounts.read().unwrap_or_else(|p| p.into_inner());
		let ldap = self.ldap_accounts.read().unwrap_or_else(|p| p.into_inner());
		sql.iter()
			.map(|account| (account.name.clone(), account.addresses.clone()))
			.chain(
				ldap.iter()
					.map(|account| (account.name.clone(), account.addresses.clone())),
			)
			.collect()
	}
}
