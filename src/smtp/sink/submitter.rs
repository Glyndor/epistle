//! The identifier of the account that submitted a message, as the submission
//! path hands it on.

use crate::directory_store::AccountId;

/// Which identifier the queue entry of a submission is written with.
///
/// A submission that goes straight to the queue is written with the one the
/// account holds at that moment, which is [`SubmitterId::Current`]. One that
/// waited first (undo send) was accepted under the identifier its account held
/// then, and the name may have changed hands since: it keeps that one, even
/// when there was none ([`SubmitterId::Captured`] of `None`), and is never
/// handed the identifier of whoever holds the name when it is released.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SubmitterId {
	/// Not captured yet: the sink asks who holds the name now.
	#[default]
	Current,
	/// Captured when the submission was accepted; `None` when the account
	/// held no identifier then, as with a submission held by an older release.
	Captured(Option<AccountId>),
}

impl SubmitterId {
	/// The identifier to write next to the account `account`.
	pub fn of(self, account: &str) -> Option<AccountId> {
		match self {
			Self::Current => crate::directory_store::current_id(account),
			Self::Captured(id) => id,
		}
	}
}
