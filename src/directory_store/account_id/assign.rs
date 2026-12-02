//! The identifier at the two ends of a dynamic account's life: given when it
//! is created, retired when it is removed. Both run inside the closure of
//! [`AccountStore::mutate_store`], under the lock of `accounts.toml`, so the
//! registry, the marker and `accounts.toml` change in the same critical
//! section, and a failure here stops the write of `accounts.toml`.

use super::AccountId;
use super::marker::{self, Marker};
use super::registry::{self, Registry, Source};
use crate::directory_store::{AccountStore, DynamicAccount, StoreError};

impl AccountStore {
	/// Give the new dynamic account `account` an identifier that is new, whatever
	/// `account.id` held, and record it in the marker and in the registry.
	///
	/// Whatever the name still has from an earlier account (a registry entry,
	/// a marker left in a directory that was put back) is retired first and
	/// logged: the new account never takes it over. Call it after every check
	/// that can refuse the account, so a refusal leaves nothing behind.
	pub(in crate::directory_store) fn issue_account_id(
		&self,
		account: &mut DynamicAccount,
	) -> Result<(), StoreError> {
		let data_dir = self.data_dir();
		let registry_path = registry::path(data_dir);
		let mut registry = Registry::load(&registry_path)?;
		let now = registry::now();
		let mut leftovers = registry.retire_name(Source::Dynamic, &account.name, &now);
		if let Marker::Valid(old) = marker::read(data_dir, &account.name)
			&& !leftovers.contains(&old)
		{
			leftovers.push(old);
		}
		let id = AccountId::new();
		marker::install(data_dir, &account.name, id)?;
		for old in &leftovers {
			registry.retire(*old, &account.name, &now);
		}
		registry.insert(id, &account.name, Source::Dynamic, &now);
		registry.save(&registry_path)?;
		if !leftovers.is_empty() {
			tracing::warn!(
				account = %crate::log_id::account(&account.name),
				retired = leftovers.len(),
				"a new account took a name that still had an identifier; the old one is retired"
			);
		}
		account.id = Some(id);
		Ok(())
	}

	/// Retire the identifiers of the dynamic account `name`, which is being
	/// removed: `held` is the one its row in `accounts.toml` carried, and the
	/// registry's entry for the name goes too. Nothing is written when the
	/// account never had one.
	pub(in crate::directory_store) fn retire_account_id(
		&self,
		name: &str,
		held: Option<AccountId>,
	) -> Result<(), StoreError> {
		let registry_path = registry::path(self.data_dir());
		let mut registry = Registry::load(&registry_path)?;
		let now = registry::now();
		let mut retired = registry.retire_name(Source::Dynamic, name, &now);
		if let Some(held) = held
			&& !registry.is_tombstoned(held)
		{
			registry.retire(held, name, &now);
			retired.push(held);
		}
		if !retired.is_empty() {
			registry.save(&registry_path)?;
		}
		Ok(())
	}
}
