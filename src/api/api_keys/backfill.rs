//! Giving the keys bound to an account that predate the account identifier the
//! one the account holds now.

use super::{ApiKeyFile, ApiKeyStore};
use crate::directory_store::{AccountId, Superseded, replacement};

impl ApiKeyStore {
	/// Write into every key bound to an account that has no `account_id` the
	/// identifier `id_of` gives for that account, and say how many got one. A
	/// key bound to no account and one bound to an account that has no
	/// identifier are left as they are, and so is one that has an
	/// `account_id`, unless `superseded` says the account lost that identifier
	/// to a new one, which is written over it so that the key keeps working.
	/// The file is rewritten, once and atomically under its lock, only
	/// when there is something to give.
	pub fn fill_account_ids(
		&mut self,
		id_of: impl Fn(&str) -> Option<AccountId>,
		superseded: &Superseded,
	) -> std::io::Result<usize> {
		let wanted = self.keys.iter().any(|key| {
			let Some(account) = key.account.as_deref() else {
				return false;
			};
			replacement(superseded, account, key.account_id).is_some()
				|| (key.account_id.is_none() && id_of(account).is_some())
		});
		if !wanted {
			return Ok(0);
		}
		let mut filled = 0;
		let new_state = crate::storage::locked::edit(
			&self.path,
			|text| {
				toml::from_str::<ApiKeyFile>(text)
					.map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
			},
			|state| {
				toml::to_string_pretty(state)
					.map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
			},
			ApiKeyFile::default,
			|state: &mut ApiKeyFile| -> std::io::Result<()> {
				for key in &mut state.keys {
					let Some(account) = key.account.as_deref() else {
						continue;
					};
					if let Some(new) = replacement(superseded, account, key.account_id) {
						key.account_id = Some(new);
						filled += 1;
					} else if key.account_id.is_none()
						&& let Some(id) = id_of(account)
					{
						key.account_id = Some(id);
						filled += 1;
					}
				}
				Ok(())
			},
		)?;
		self.keys = new_state.keys;
		Ok(filled)
	}
}
