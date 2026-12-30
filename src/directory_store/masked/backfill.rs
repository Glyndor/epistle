//! Giving the masked addresses that predate the account identifier the one
//! their account holds now.

use std::collections::BTreeSet;

use super::{AccountId, EditError, MaskedAddressStore, MaskedFile, StoreError, edit};

impl MaskedAddressStore {
	/// The names of the accounts that own an address with no `owner_id`: what
	/// [`Self::fill_owner_ids`] could give an identifier to.
	pub fn accounts_without_owner_id(&self) -> BTreeSet<String> {
		self.entries
			.values()
			.filter(|entry| entry.owner_id.is_none())
			.map(|entry| entry.account.clone())
			.collect()
	}

	/// Write into every masked address that has no `owner_id` the identifier
	/// `id_of` gives for its account, and say how many got one. An address of
	/// an account that has no identifier, and one that already has an
	/// `owner_id`, are left as they are. The file is rewritten, once and
	/// atomically under its lock, only when there is something to give.
	pub fn fill_owner_ids(
		&mut self,
		id_of: impl Fn(&str) -> Option<AccountId>,
	) -> Result<usize, StoreError> {
		let wanted = self
			.entries
			.values()
			.any(|entry| entry.owner_id.is_none() && id_of(&entry.account).is_some());
		if !wanted {
			return Ok(0);
		}
		let mut filled = 0;
		let new_state = edit(
			&self.path,
			|text| {
				serde_json::from_str::<MaskedFile>(text).map_err(|error| {
					crate::storage::unparsable::json_io_error("the masked addresses file", &error)
				})
			},
			|state| {
				serde_json::to_string_pretty(state)
					.map_err(|error| std::io::Error::other(error.to_string()))
			},
			MaskedFile::default,
			|state: &mut MaskedFile| -> Result<(), StoreError> {
				for entry in state.addresses.values_mut() {
					if entry.owner_id.is_none()
						&& let Some(id) = id_of(&entry.account)
					{
						entry.owner_id = Some(id);
						filled += 1;
					}
				}
				Ok(())
			},
		)
		.map_err(|error| match error {
			EditError::Io(io) => StoreError::Io(io),
			EditError::Mutate(store) => store,
		})?;
		self.entries = new_state.addresses;
		Ok(filled)
	}
}
