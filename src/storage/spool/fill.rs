//! Giving the queue entries that predate the account identifier the one their
//! account holds now.

use super::*;
use crate::directory_store::AccountId;

impl FsSpool {
	/// Write into every envelope that names its submitting account and holds
	/// no `account_id` the identifier `id_of` gives for that account, and say
	/// how many got one. An envelope of an account that has no identifier,
	/// one that names no account and one that already has an identifier are
	/// left as they are. An entry that leaves the queue while the pass runs is
	/// skipped; any other failure to read or write an envelope stops the
	/// pass and is returned.
	pub fn fill_account_ids(
		&self,
		id_of: impl Fn(&str) -> Option<AccountId>,
	) -> std::io::Result<usize> {
		let mut filled = 0;
		for id in self.list()? {
			let envelope = match self.load_envelope(id) {
				Ok(envelope) => envelope,
				Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
				Err(error) => return Err(error),
			};
			let wanted = envelope.account_id.is_none()
				&& envelope.account.as_deref().and_then(&id_of).is_some();
			if !wanted {
				continue;
			}
			let updated = self.update_envelope(id, |envelope| {
				if envelope.account_id.is_none() {
					envelope.account_id = envelope.account.as_deref().and_then(&id_of);
				}
			});
			match updated {
				Ok(_) => filled += 1,
				Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
				Err(error) => return Err(error),
			}
		}
		Ok(filled)
	}
}
