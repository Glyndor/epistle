//! A secret that waits for its first code: kept beside the records of the
//! factors in force, for a bounded time and a bounded number of wrong codes,
//! one for each account.

use serde::{Deserialize, Serialize};

use super::ledger::FactorLedger;
use crate::directory_store::AccountId;

/// How long a secret waits for its first code, in seconds.
const PENDING_SECS: u64 = 600;
/// Wrong codes after which a waiting secret is dropped.
const PENDING_MISSES: u32 = 5;

/// A secret that waits for its first code.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Pending {
	/// The secret as it is kept at rest.
	pub(super) secret: String,
	/// The credentials the account held when the secret was made.
	pub(super) marker: String,
	expires_at: u64,
	#[serde(default)]
	misses: u32,
	/// The identifier of the account that made the secret, when it had one.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	owner: Option<AccountId>,
}

impl Pending {
	pub(super) fn new(secret: String, marker: String, owner: Option<AccountId>) -> Self {
		Self {
			secret,
			marker,
			expires_at: crate::limits::epoch_now().saturating_add(PENDING_SECS),
			misses: 0,
			owner,
		}
	}

	/// Whether the secret still waits: its time lasts and its wrong codes are
	/// not used up.
	pub(super) fn alive(&self) -> bool {
		self.expires_at > crate::limits::epoch_now() && self.misses < PENDING_MISSES
	}

	/// Whether the secret belongs to the account that held the name, with
	/// identifier `id`, being removed. A secret that names no identifier
	/// belongs to no account that holds the name by now: `held` says whether
	/// one does.
	fn belongs_to(&self, id: Option<AccountId>, held: bool) -> bool {
		match self.owner {
			Some(owner) => Some(owner) == id,
			None => !held,
		}
	}
}

/// A waiting secret taken away by a change of the factor, to put back when the
/// change is not written.
#[derive(Debug)]
pub(in crate::directory_store) struct Dropped {
	ledger: FactorLedger,
	account: String,
	pending: Pending,
}

impl Dropped {
	/// The secret as the records kept it, which names the enrolment.
	pub(in crate::directory_store) fn secret(&self) -> &str {
		&self.pending.secret
	}

	/// Let the secret wait again, unless it expired or another one waits.
	pub(in crate::directory_store) fn put_back(self) {
		if let Err(error) = self.ledger.restore_pending(&self.account, self.pending) {
			tracing::warn!(
				target: "epistle::auth",
				event = "totp.records.not_restored",
				error = %error,
				"the waiting second factor could not be put back; the enrolment has to start again"
			);
		}
	}
}

impl FactorLedger {
	/// Keep `pending` for `account`, in place of any other.
	pub(super) fn put_pending(&self, account: &str, pending: Pending) -> std::io::Result<()> {
		self.edit(|state| {
			state.pending.insert(account.to_string(), pending);
			Some(())
		})?;
		Ok(())
	}

	/// The secret that waits for `account`, while its time lasts. One that
	/// expired, whoever it waits for, is removed from the file.
	pub(super) fn pending(&self, account: &str) -> std::io::Result<Option<Pending>> {
		let mut state = self.load()?;
		if state.pending.values().any(|waiting| !waiting.alive()) {
			self.edit(|_| None::<()>)?;
		}
		Ok(state.pending.remove(account).filter(Pending::alive))
	}

	/// Count a wrong code against the secret `expected` that waits for
	/// `account`. Nothing counts once another enrolment has taken its place.
	pub(super) fn miss_pending(&self, account: &str, expected: &str) -> std::io::Result<()> {
		self.edit(|state| {
			let waiting = state.pending.get_mut(account)?;
			if waiting.secret != expected {
				return None;
			}
			waiting.misses = waiting.misses.saturating_add(1);
			if !waiting.alive() {
				state.pending.remove(account);
			}
			Some(())
		})?;
		Ok(())
	}

	/// Take away the secret that waits for `account`, whatever it is, because
	/// the factor of the account is changing. The caller holds the accounts
	/// lock, so no other one starts to wait meanwhile; with nothing waiting the
	/// records are neither locked nor written. A take that was written but
	/// could not be made durable stands.
	pub(in crate::directory_store) fn take_waiting(
		&self,
		account: &str,
	) -> std::io::Result<Option<Dropped>> {
		if !self.load()?.pending.contains_key(account) {
			return Ok(None);
		}
		let (taken, unsynced) = self.edit_written(|state| state.pending.remove(account))?;
		if let Some(error) = unsynced {
			tracing::warn!(
				target: "epistle::auth",
				event = "totp.records.not_durable",
				error = %error,
				"the waiting secret was dropped, but the records may not survive a power failure"
			);
		}
		Ok(taken.map(|pending| Dropped {
			ledger: self.clone(),
			account: account.to_string(),
			pending,
		}))
	}

	/// Put back `pending`, taken from `account` by a change that was not
	/// written, unless it expired or another secret waits by now.
	fn restore_pending(&self, account: &str, pending: Pending) -> std::io::Result<()> {
		self.edit(|state| {
			if !pending.alive() || state.pending.contains_key(account) {
				return None;
			}
			state.pending.insert(account.to_string(), pending);
			Some(())
		})?;
		Ok(())
	}

	/// Drop the secret that waits for `account`, when it belongs to the account
	/// `id` that held the name. Writes nothing when none does.
	pub(super) fn drop_pending(
		&self,
		account: &str,
		id: Option<AccountId>,
		held: bool,
	) -> std::io::Result<()> {
		self.edit(|state| {
			if !state.pending.get(account)?.belongs_to(id, held) {
				return None;
			}
			state.pending.remove(account)
		})?;
		Ok(())
	}
}
