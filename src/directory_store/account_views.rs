//! Account-lookup helpers on [`AccountStore`].
//!
//! Sibling so the primary `AccountStore` impl stays under the per-file
//! line budget. The methods here are the cheap lookups the CLI uses
//! before mutating anything: `account_known` is the gate the
//! destructive commands share, and `static_view` is the read path
//! `account show` uses to render the public view of a static account.
//! [`HeldAccounts`] is the lookup for a write that has to stay true of the
//! accounts until it is on disk.

use super::{AccountStore, DynamicAccount, DynamicFile, StoreError};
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

/// Who held an account name when a request was admitted, for a later write
/// to decide on the current account: from [`AccountStore::holder_of`].
///
/// The write is refused unless the same holder still has the name.
#[derive(Clone)]
pub(crate) struct Holder {
	name: String,
	id: Option<super::AccountId>,
	/// The whole row, kept only for an account with no identifier: nothing
	/// else tells its holder apart, so any change to it refuses the write.
	row: Option<serde_json::Value>,
	fixed: bool,
	crypto: crate::storage::MessageCrypto,
}

impl Holder {
	/// Whether `current`, read under the lock that covers the write, is the
	/// account this was taken from.
	pub(crate) fn is(&self, current: &DynamicAccount) -> bool {
		if self.fixed || current.name != self.name {
			return false;
		}
		match self.id {
			Some(id) => current.id == Some(id),
			None => self.row.is_some() && self.row == comparable(&self.crypto, current),
		}
	}
}

/// A row as two reads of it compare: the second-factor secret opened, since
/// the same secret is sealed differently on disk and in memory.
fn comparable(
	crypto: &crate::storage::MessageCrypto,
	account: &DynamicAccount,
) -> Option<serde_json::Value> {
	let mut account = account.clone();
	account.totp_secret = account
		.totp_secret
		.map(|stored| super::set_totp::try_open(crypto, &stored).unwrap_or(stored));
	serde_json::to_value(&account).ok()
}

impl HeldAccounts<'_> {
	/// Every static and dynamic account, once: its name, its addresses and
	/// the identifier [`Self::id_of`] would give it, in one walk. A static
	/// account hides a dynamic one of the same name.
	pub(crate) fn every_account(
		&self,
	) -> impl Iterator<Item = (&str, &[String], Option<super::AccountId>)> {
		let store = self.store;
		let fixed = store.static_accounts.iter().map(move |account| {
			(
				account.name.as_str(),
				account.addresses.as_slice(),
				store.account_id_in(&[], &account.name),
			)
		});
		let dynamic = self
			.file
			.accounts
			.iter()
			.filter(move |account| !store.is_static(&account.name))
			.map(|account| {
				(
					account.name.as_str(),
					account.addresses.as_slice(),
					account.id,
				)
			});
		fixed.chain(dynamic)
	}

	/// The dynamic account `name`, as `accounts.toml` has it now.
	pub(crate) fn row(&self, name: &str) -> Option<&DynamicAccount> {
		self.file
			.accounts
			.iter()
			.find(|account| account.name == name)
	}

	/// The name, addresses and identifier of every account the hold covers:
	/// the static ones of the configuration and then the dynamic ones
	/// `accounts.toml` holds now. One snapshot, the one the lock holds still,
	/// read in one walk. A name both have is one account, as the log names it:
	/// listed once, with the addresses of both and the static identifier, so a
	/// key confined to some domains reaches it only when it covers all of them.
	pub fn accounts_with_ids(&self) -> Vec<(String, Vec<String>, Option<super::AccountId>)> {
		let ids = self.store.static_ids.read().expect("store lock");
		let mut listed: Vec<(String, Vec<String>, Option<super::AccountId>)> = Vec::new();
		let mut places = std::collections::HashMap::new();
		for account in &self.store.static_accounts {
			places.insert(account.name.as_str(), listed.len());
			let id = ids.get(&account.name).copied();
			listed.push((account.name.clone(), account.addresses.clone(), id));
		}
		for account in &self.file.accounts {
			match places.get(account.name.as_str()) {
				Some(&place) => listed[place].1.extend(account.addresses.iter().cloned()),
				None => listed.push((account.name.clone(), account.addresses.clone(), account.id)),
			}
		}
		listed
	}

	/// The addresses of the account `name`, static or dynamic, as
	/// `accounts.toml` has them now; `None` when there is no such account.
	pub fn addresses_of(&self, name: &str) -> Option<Vec<String>> {
		#[cfg(test)]
		tally::lookup(&self.store.path);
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
		#[cfg(test)]
		tally::lookup(&self.store.path);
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
		self.held_under(lock)
	}

	/// [`Self::hold_accounts`] for a request: it gives up, with
	/// [`std::io::ErrorKind::TimedOut`], when the lock stays taken.
	pub(crate) fn hold_accounts_bounded(&self) -> Result<HeldAccounts<'_>, StoreError> {
		crate::util::blocking::may_block(|| {
			self.hold_accounts_within(super::second_factor::LOCK_WAIT)
		})
	}

	/// [`Self::hold_accounts`] waiting at most `wait` for the lock, for a
	/// request that must answer in bounded time.
	pub(crate) fn hold_accounts_within(
		&self,
		wait: std::time::Duration,
	) -> Result<HeldAccounts<'_>, StoreError> {
		let lock = FileLock::acquire_within(&lock_path(&self.path), wait)?;
		self.held_under(lock)
	}

	/// How many times this store's holds have read `accounts.toml`, and how
	/// many accounts have been looked up by name under them.
	#[cfg(test)]
	pub(crate) fn held_tally(&self) -> (usize, usize) {
		tally::of(&self.path)
	}

	fn held_under(&self, lock: FileLock) -> Result<HeldAccounts<'_>, StoreError> {
		#[cfg(test)]
		tally::read(&self.path);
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

	/// Who holds `name` now; `None` when no static or dynamic account has it.
	pub(crate) fn holder_of(&self, name: &str) -> Option<Holder> {
		let holder = |id, row, fixed| Holder {
			name: name.to_string(),
			id,
			row,
			fixed,
			crypto: self.crypto.clone(),
		};
		if self.is_static(name) {
			return Some(holder(self.account_id(name), None, true));
		}
		let current = self.dynamic(name)?;
		let row = match current.id {
			Some(_) => None,
			None => comparable(&self.crypto, &current),
		};
		Some(holder(current.id, row, false))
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

/// Counts of the work done under the holds of each store, so that a test can
/// tell one walk of the accounts from one lookup per account. Kept by file, as
/// a hold can run on another thread than its test.
#[cfg(test)]
mod tally {
	use std::collections::HashMap;
	use std::path::{Path, PathBuf};
	use std::sync::{LazyLock, Mutex};

	static COUNTS: LazyLock<Mutex<HashMap<PathBuf, (usize, usize)>>> =
		LazyLock::new(Mutex::default);

	fn add(path: &Path, reads: usize, lookups: usize) {
		let mut counts = COUNTS.lock().expect("tally lock");
		let count = counts.entry(path.to_path_buf()).or_default();
		count.0 += reads;
		count.1 += lookups;
	}

	pub(super) fn read(path: &Path) {
		add(path, 1, 0);
	}

	pub(super) fn lookup(path: &Path) {
		add(path, 0, 1);
	}

	pub(super) fn of(path: &Path) -> (usize, usize) {
		let counts = COUNTS.lock().expect("tally lock");
		counts.get(path).copied().unwrap_or_default()
	}
}
