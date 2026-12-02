//! The rules of an account in the account store, and the rules of every
//! account and alias as the directory is built from them.
//!
//! Only a dynamic account keeps rules: they live in `accounts.toml` with the
//! rest of the account. The rules of an alias live in its entry of the alias
//! state file, and `epistle alias rules` writes them there.

use super::{AccountStore, DynamicAccount, StoreError};
use crate::address_rules::AddressRules;
use crate::config::Alias;

impl AccountStore {
	/// Change the rules of the dynamic account `name` under the lock of
	/// `accounts.toml` and return them as they were and as they are now.
	/// `edit` runs on the rules read under the lock, so two commands that
	/// each add an entry both keep theirs. `NotFound` for a static account
	/// and an unknown name.
	pub fn edit_rules<F>(
		&self,
		name: &str,
		edit: F,
	) -> Result<(AddressRules, AddressRules), StoreError>
	where
		F: FnOnce(&mut AddressRules) -> Result<(), StoreError>,
	{
		let mut seen = None;
		self.mutate_store(|state| {
			let target = state
				.accounts
				.iter_mut()
				.find(|account| account.name == name)
				.ok_or_else(|| StoreError::NotFound(name.to_string()))?;
			let before = target.rules.clone();
			edit(&mut target.rules)?;
			seen = Some((before, target.rules.clone()));
			Ok(())
		})?;
		Ok(seen.expect("closure ran"))
	}

	/// The rules of the dynamic account `name`. `None` for a static account
	/// and an unknown name, which have none.
	pub fn rules(&self, name: &str) -> Option<AddressRules> {
		self.dynamic(name).map(|account| account.rules)
	}
}

/// The non-empty rules of every dynamic account, by account name.
///
/// An entry that does not parse is not refused here, because the command that
/// clears it has to be able to open the store: its list keeps restricting, so
/// the account refuses everybody it names, and the log says so, by the
/// pseudonym of the account, each time the directory is built.
pub(super) fn account_rules(dynamic: &[DynamicAccount]) -> Vec<(String, AddressRules)> {
	dynamic
		.iter()
		.filter(|account| !account.rules.is_empty())
		.inspect(|account| {
			if let Err(why) = account.rules.validate() {
				tracing::warn!(
					account = %crate::log_id::account(&account.name),
					"the rules of the account hold an entry that does not parse ({why}); the list \
					 refuses everybody until `epistle account rules clear` or the file is fixed"
				);
			}
		})
		.map(|account| (account.name.clone(), account.rules.clone()))
		.collect()
}

/// The non-empty rules of every multi-target alias, by alias address.
pub(super) fn alias_rules(aliases: &[Alias]) -> Vec<(String, AddressRules)> {
	aliases
		.iter()
		.filter(|alias| !alias.rules.is_empty())
		.map(|alias| (alias.address.clone(), alias.rules.clone()))
		.collect()
}
