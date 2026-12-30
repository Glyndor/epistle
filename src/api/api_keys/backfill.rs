//! Giving the keys bound to an account that predate the account identifier the
//! one the account holds now.

use super::{ApiKeyFile, ApiKeyStore};
use crate::directory_store::AccountId;

impl ApiKeyStore {
	/// Write into every key bound to an account that has no `account_id` the
	/// identifier `id_of` gives for that account, and say how many got one. A
	/// key bound to no account, one bound to an account that has no
	/// identifier, and one that already has an `account_id` are left as they
	/// are. The file is rewritten, once and atomically under its lock, only
	/// when there is something to give.
	pub fn fill_account_ids(
		&mut self,
		id_of: impl Fn(&str) -> Option<AccountId>,
	) -> std::io::Result<usize> {
		let wanted = self.keys.iter().any(|key| {
			key.account_id.is_none() && key.account.as_deref().and_then(&id_of).is_some()
		});
		if !wanted {
			return Ok(0);
		}
		let mut filled = 0;
		let new_state = crate::storage::locked::edit(
			&self.path,
			|text| {
				toml::from_str::<ApiKeyFile>(text).map_err(|error| {
					std::io::Error::new(
						std::io::ErrorKind::InvalidData,
						crate::storage::unparsable::unparsable(
							"api_keys.toml",
							crate::storage::unparsable::toml_place(text, &error),
						),
					)
				})
			},
			|state| {
				toml::to_string_pretty(state)
					.map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
			},
			ApiKeyFile::default,
			|state: &mut ApiKeyFile| -> std::io::Result<()> {
				for key in &mut state.keys {
					if key.account_id.is_none()
						&& let Some(id) = key.account.as_deref().and_then(&id_of)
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
