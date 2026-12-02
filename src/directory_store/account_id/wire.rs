//! The identifier of an account as a client sees it.
//!
//! JMAP calls it `accountId` and SCIM calls it `id`. Both show the
//! [`AccountId`] of the account in its canonical text form, and the name of
//! the account while it holds none (an account of an SQL or LDAP directory,
//! or one that predates the identifier and whose server has not started
//! since). Both take either form back: a client that stored the name before
//! the identifier was shown keeps working.

use super::AccountId;
use crate::directory_store::AccountStore;

/// What a client is shown for the account `name`: the text of `id` when the
/// account holds one, else the name.
pub fn wire_id(name: &str, id: Option<AccountId>) -> String {
	id.map_or_else(|| name.to_string(), |id| id.to_string())
}

impl AccountStore {
	/// What a client is shown for the account `name` (see [`wire_id`]).
	pub fn account_wire_id(&self, name: &str) -> String {
		wire_id(name, self.account_id(name))
	}

	/// The account name a client's `raw` identifier stands for.
	///
	/// A text in the form of an identifier is looked up among the identifiers
	/// the live accounts hold, and `None` means no account holds it, which
	/// includes an identifier that was retired. Any other text is taken as a
	/// name, and returned as it came: whether an account of that name exists
	/// is for the caller to find out.
	pub fn resolve_wire_id(&self, raw: &str) -> Option<String> {
		let Ok(id) = raw.parse::<AccountId>() else {
			return Some(raw.to_string());
		};
		let fixed = self
			.static_ids
			.read()
			.expect("store lock")
			.iter()
			.find(|(name, held)| **held == id && self.is_static(name))
			.map(|(name, _)| name.clone());
		fixed.or_else(|| {
			self.dynamic
				.read()
				.expect("store lock")
				.iter()
				.find(|account| account.id == Some(id))
				.map(|account| account.name.clone())
		})
	}
}
