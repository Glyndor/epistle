//! An explicit sign-out: the sessions an account holds end at their next
//! check, whatever protocol they use. The password and the second factor stay.

use super::credential_reset::credentials_changed;
use super::{AccountStore, StoreError};

impl AccountStore {
	/// Move the credential generation of the dynamic account `name`, so every
	/// session that signed in with the former one ends, and clear the record
	/// of a rewritten hash, so a refresh grant issued before stops matching
	/// too. Returns the new generation. An account that is not dynamic, or does
	/// not exist, is `NotFound`.
	pub fn sign_out(&self, name: &str) -> Result<u64, StoreError> {
		let mut generation = 0;
		self.mutate_store(|state| {
			let account = state
				.accounts
				.iter_mut()
				.find(|account| account.name == name)
				.ok_or_else(|| StoreError::NotFound(name.to_string()))?;
			credentials_changed(account);
			account.rehashed = None;
			generation = account.credential_generation;
			Ok(())
		})?;
		Ok(generation)
	}
}

#[cfg(test)]
mod tests;
