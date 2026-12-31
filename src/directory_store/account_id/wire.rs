//! The identifier of an account as a client sees it.
//!
//! JMAP calls it `accountId` and SCIM calls it `id`. Both show the
//! [`AccountId`] of the account in its canonical text form, and the name of
//! the account while it holds none (an account of an SQL or LDAP directory,
//! or one that predates the identifier and whose server has not started
//! since). Both take either form back: a client that stored the name before
//! the identifier was shown keeps working, unless the name looks like another
//! account's identifier, which no request can tell apart.

use super::AccountId;
use crate::directory_store::AccountStore;

/// The account a client's identifier stands for, and how it was named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireTarget {
	/// The text is a name, or an account's name that has the shape of an
	/// identifier. Nothing ties the request to one account but the name.
	Name(String),
	/// The text is the identifier of the account `name` holds. A request
	/// aimed at `id` must not reach another account that takes the name later.
	Id {
		/// The name the account holds.
		name: String,
		/// The identifier the client asked by.
		id: AccountId,
	},
}

impl WireTarget {
	/// The name of the account.
	pub fn name(&self) -> &str {
		match self {
			Self::Name(name) | Self::Id { name, .. } => name,
		}
	}

	/// The identifier the client asked by, when it asked by one.
	pub fn id(&self) -> Option<AccountId> {
		match self {
			Self::Name(_) => None,
			Self::Id { id, .. } => Some(*id),
		}
	}

	/// The name of the account, owned.
	pub fn into_name(self) -> String {
		match self {
			Self::Name(name) | Self::Id { name, .. } => name,
		}
	}
}

/// Why no account is named by a client's identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireRefusal {
	/// No live account holds the identifier or has the name.
	Unknown,
	/// One account holds the identifier and another has the same text as its
	/// name.
	Ambiguous,
}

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

	/// The account name a client's `raw` identifier stands for: what
	/// `resolve_wire` finds, without the identifier it was found by.
	/// `None` for an identifier no account holds (a retired one included) and
	/// for a text that is both the identifier of one account and the name of
	/// another. A text that is no identifier is taken as a name and returned
	/// as it came: whether an account of that name exists is for the caller to
	/// find out.
	pub fn resolve_wire_id(&self, raw: &str) -> Option<String> {
		self.resolve_wire(raw).ok().map(WireTarget::into_name)
	}

	/// The account a client's `raw` identifier stands for.
	///
	/// A text that is no identifier is a name, returned as it came. A text in
	/// the form of an identifier is looked up two ways: among the identifiers
	/// the live accounts hold, and among their names, because an account made
	/// before names were refused that shape keeps its name. The holder of the
	/// identifier alone is found, or the account of that name alone; when
	/// neither exists the answer is `WireRefusal::Unknown`, which includes
	/// an identifier that was retired, and when they are two accounts it is
	/// `WireRefusal::Ambiguous`: the text cannot tell which one the client
	/// meant, and acting on either could change the other's data.
	pub fn resolve_wire(&self, raw: &str) -> Result<WireTarget, WireRefusal> {
		let Ok(id) = raw.parse::<AccountId>() else {
			return Ok(WireTarget::Name(raw.to_string()));
		};
		match (self.holder_name_of(id), self.has_account_named(raw)) {
			(Some(name), false) => Ok(WireTarget::Id { name, id }),
			(None, true) => Ok(WireTarget::Name(raw.to_string())),
			(None, false) => Err(WireRefusal::Unknown),
			// The account that is named after its own identifier.
			(Some(name), true) if name == raw => Ok(WireTarget::Id { name, id }),
			(Some(_), true) => Err(WireRefusal::Ambiguous),
		}
	}

	/// The name of the live account that holds `id`.
	fn holder_name_of(&self, id: AccountId) -> Option<String> {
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

	/// Whether a static or dynamic account is named exactly `name`.
	fn has_account_named(&self, name: &str) -> bool {
		self.is_static(name)
			|| self
				.dynamic
				.read()
				.expect("store lock")
				.iter()
				.any(|account| account.name == name)
	}
}
