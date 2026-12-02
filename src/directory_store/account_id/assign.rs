//! The identifier at the two ends of a dynamic account's life: given when it
//! is created, retired when it is removed. Both run inside the closure of
//! `AccountStore::mutate_store`, under the lock of `accounts.toml`.
//!
//! On creation the registry is written first and the marker last: the row of
//! `accounts.toml` is written by the store right after the closure returns,
//! and a failure anywhere in between leaves, at worst, a registry entry for
//! an account that was not created, which the next pass retires.

use super::AccountId;
use super::marker::{self, Marker};
use super::registry::{self, Registry, Source};
use crate::directory_store::{AccountStore, DynamicAccount, StoreError};

impl AccountStore {
	/// Give the new dynamic account `account` an identifier that is new,
	/// whatever `account.id` held, and record it in the registry and, when the
	/// account already has a directory, in its marker.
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
		let mut registry = self.load_registry(&registry_path)?;
		let now = registry::now();
		let mut leftovers = registry.retire_name(Source::Dynamic, &account.name, &now);
		let id = AccountId::new();
		if let Marker::Valid(old) = marker::read(data_dir, &account.name)
			&& !leftovers.contains(&old)
		{
			registry.retire_owned(Source::Dynamic, &account.name, old, &now);
			leftovers.push(old);
		}
		registry.insert(id, &account.name, Source::Dynamic, &now);
		registry.save(&registry_path)?;
		marker::install_all(data_dir, &[(account.name.clone(), id)]);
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
		let mut registry = self.load_registry(&registry_path)?;
		let now = registry::now();
		let mut changed = !registry.retire_name(Source::Dynamic, name, &now).is_empty();
		if let Some(held) = held
			&& !registry.is_tombstoned(held)
		{
			registry.retire_owned(Source::Dynamic, name, held, &now);
			changed = true;
		}
		if changed {
			registry.save(&registry_path)?;
		}
		Ok(())
	}

	/// Whether the registry can be read, so that a removal which is about to
	/// destroy an account's data finds out before it starts, not when it
	/// retires the identifier at the end.
	pub(in crate::directory_store) fn check_account_id_registry(&self) -> Result<(), StoreError> {
		self.load_registry(&registry::path(self.data_dir()))
			.map(drop)
	}

	/// Read the registry for a write that depends on it. An unreadable one
	/// refuses the write with an error that names the file and says what to
	/// do, and is logged, because the API answers such an error with a bare
	/// `500`: accounts cannot be created or removed until the file is
	/// repaired or removed.
	fn load_registry(&self, path: &std::path::Path) -> Result<Registry, StoreError> {
		Registry::load(path).map_err(|error| {
			tracing::error!(
				%error,
				"accounts cannot be created or removed until the account identifier registry is repaired or removed"
			);
			StoreError::Io(error)
		})
	}
}
