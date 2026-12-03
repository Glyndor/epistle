//! Giving the app passwords that predate the account identifier the one their
//! account holds now.

use super::{AppPassword, AppPasswordStore};
use crate::directory_store::{AccountId, StoreError};

impl AppPasswordStore {
	/// Write into every app password that has no `account_id` the identifier
	/// `id_of` gives for its account, and say how many got one. A password of
	/// an account that has no identifier, and one that already has an
	/// identifier, are left as they are. The file is rewritten, once and
	/// atomically under its lock, only when there is something to give; `commit`
	/// then sees the post-write entries under that lock, like
	/// [`Self::add_within_and_commit`].
	pub(crate) fn fill_account_ids(
		&mut self,
		id_of: impl Fn(&str) -> Option<AccountId>,
		commit: impl FnOnce(&[(String, AppPassword)]),
	) -> Result<usize, StoreError> {
		let wanted = self.accounts.iter().any(|(name, list)| {
			list.iter().any(|app| app.account_id.is_none()) && id_of(name).is_some()
		});
		if !wanted {
			return Ok(0);
		}
		let mut filled = 0;
		self.edit_committed(
			|state| {
				for (name, entry) in &mut state.accounts {
					let Some(id) = id_of(name) else {
						continue;
					};
					for app in entry
						.passwords
						.iter_mut()
						.filter(|app| app.account_id.is_none())
					{
						app.account_id = Some(id);
						filled += 1;
					}
				}
				Ok(())
			},
			commit,
		)?;
		Ok(filled)
	}
}
