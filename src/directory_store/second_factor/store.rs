//! The second factor as the account store changes it: activation after a
//! first code, a new set of recovery codes, and the records that go when the
//! secret or the account does.

use super::ledger::{FactorLedger, lock_bounded};
use super::pending::Pending;
use super::recovery::Issued;
use crate::directory_store::{AccountId, AccountStore, DynamicAccount, StoreError, set_totp};

/// The refusal of recovery codes for an account without a second factor.
const NO_FACTOR: &str = "the account has no second factor";
/// The refusal for a secret that cannot be opened.
const SEALED: &str = "the second factor cannot be opened: the key that sealed it is missing";

/// A new set of recovery codes, in force.
#[derive(Debug)]
pub(crate) struct NewCodes {
	/// The codes, to show once.
	pub(crate) codes: Vec<String>,
	/// Why the change may not survive a power failure, when it could not be
	/// made durable.
	pub(crate) unsynced: Option<std::io::Error>,
}

/// A secret that waits for its first code, opened.
pub(crate) struct WaitingFactor {
	pub(crate) secret: String,
	/// The credentials the account held when the secret was made.
	pub(crate) marker: String,
	/// The secret as the records keep it, which names this enrolment.
	pub(crate) stored: String,
}

impl AccountStore {
	/// The second-factor records of this data directory.
	pub(crate) fn factor_ledger(&self) -> FactorLedger {
		FactorLedger::new(self.data_dir())
	}

	/// The recovery codes the dynamic account `name` has left and has used,
	/// when it has a second factor that was given a set. An error when the
	/// records cannot be read.
	pub(crate) fn recovery_codes(&self, name: &str) -> std::io::Result<Option<(usize, u32)>> {
		let Some(secret) = self
			.dynamic(name)
			.and_then(|account| account.totp_secret)
			.and_then(|stored| set_totp::try_open(&self.crypto, &stored))
		else {
			return Ok(None);
		};
		self.factor_ledger().codes(&secret)
	}

	/// Keep `secret` waiting for a first code of `name`, in place of any that
	/// waits already. The factor in force stays. `authorize` is asked about the
	/// account as it is under the store's lock, and a refusal answers like an
	/// account that does not exist.
	pub(crate) fn begin_totp_if(
		&self,
		name: &str,
		secret: &str,
		authorize: impl FnOnce(&DynamicAccount) -> bool,
	) -> Result<(), StoreError> {
		let held = self.hold_accounts_bounded()?;
		let (marker, id) = held
			.row(name)
			.filter(|account| !held.removal_pending(name) && authorize(account))
			.map(|account| (account.credential_marker(), account.id))
			.ok_or_else(|| StoreError::NotFound(name.to_string()))?;
		self.begin_totp(name, secret, marker, id)
	}

	/// [`Self::begin_totp_if`] once the account was judged.
	pub(in crate::directory_store) fn begin_totp(
		&self,
		name: &str,
		secret: &str,
		marker: String,
		id: Option<AccountId>,
	) -> Result<(), StoreError> {
		let stored = set_totp::seal(&self.crypto, secret)?;
		self.factor_ledger()
			.put_pending(name, Pending::new(stored, marker, id))?;
		Ok(())
	}

	/// The secret that waits for `name`, while its time lasts.
	pub(crate) fn pending_totp(&self, name: &str) -> Result<Option<WaitingFactor>, StoreError> {
		Ok(self.factor_ledger().pending(name)?.and_then(|pending| {
			let secret = set_totp::try_open(&self.crypto, &pending.secret)?;
			Some(WaitingFactor {
				secret,
				marker: pending.marker,
				stored: pending.secret,
			})
		}))
	}

	/// Count a wrong code against the enrolment kept as `stored`.
	pub(crate) fn miss_pending_totp(&self, name: &str, stored: &str) -> Result<(), StoreError> {
		self.factor_ledger().miss_pending(name, stored)?;
		Ok(())
	}

	/// Put the waiting secret in force as [`Self::activate_totp_if`] does. `None`
	/// when it no longer waits, so of two confirmations at once one activates
	/// it, and one that a later change of the factor dropped activates nothing.
	/// When the activation is not written the secret waits again.
	pub(crate) fn confirm_totp_if(
		&self,
		name: &str,
		waiting: &WaitingFactor,
		step: u64,
		issued: Issued,
		authorize: impl FnOnce(&DynamicAccount) -> bool,
	) -> Result<Option<NewCodes>, StoreError> {
		let mut gone = false;
		let written = self.activate(
			name,
			waiting.secret.clone(),
			step,
			issued,
			authorize,
			|waited| {
				if waited? == Some(waiting.stored.as_str()) {
					return Ok(());
				}
				gone = true;
				Err(std::io::Error::other("the secret no longer waits"))
			},
		);
		match written {
			Ok(codes) => Ok(Some(codes)),
			Err(_) if gone => Ok(None),
			// Refused because of the change that dropped the secret.
			Err(StoreError::NotFound(_))
				if self
					.factor_ledger()
					.pending(name)?
					.is_none_or(|pending| pending.secret != waiting.stored) =>
			{
				Ok(None)
			}
			Err(error) => Err(error),
		}
	}

	/// Put `secret` in force for `name`, whose code of `step` confirmed it, with
	/// the recovery codes of `issued`, and answer those codes. `authorize` is
	/// that of [`AccountStore::set_totp_if`].
	pub(crate) fn activate_totp_if(
		&self,
		name: &str,
		secret: String,
		step: u64,
		issued: Issued,
		authorize: impl FnOnce(&DynamicAccount) -> bool,
	) -> Result<NewCodes, StoreError> {
		self.activate(name, secret, step, issued, authorize, |_| Ok(()))
	}

	/// [`Self::activate_totp_if`] that asks `claim` about the secret that waited
	/// before anything is written.
	fn activate(
		&self,
		name: &str,
		secret: String,
		step: u64,
		issued: Issued,
		authorize: impl FnOnce(&DynamicAccount) -> bool,
		claim: impl FnOnce(std::io::Result<Option<&str>>) -> std::io::Result<()>,
	) -> Result<NewCodes, StoreError> {
		let Issued { codes, set } = issued;
		// The records are written only once `authorize` has passed under the
		// accounts lock, so a confirmation that loses changes nothing in the
		// ledger. When the accounts write fails, only the records of this call
		// are put back.
		let mut records_unsynced = None;
		let unsynced =
			self.replace_totp(name, Some(secret.clone()), authorize, |waited, undo| {
				claim(waited)?;
				let (change, unsynced) =
					self.factor_ledger()
						.install_undoable(&secret, set, Some(step))?;
				undo.push(change);
				records_unsynced = unsynced;
				Ok(())
			})?;
		Ok(NewCodes {
			codes,
			unsynced: unsynced.or(records_unsynced),
		})
	}

	/// Replace the recovery codes of `name` with those of `issued`, and answer
	/// them. `authorize` is asked about the account as it is under the store's
	/// lock, and a refusal answers like an account that does not exist.
	pub(crate) fn replace_recovery_codes_if(
		&self,
		name: &str,
		issued: Issued,
		authorize: impl FnOnce(&DynamicAccount) -> bool,
	) -> Result<NewCodes, StoreError> {
		let Issued { codes, set } = issued;
		// Lock order: the accounts lock first, then the ledger lock, in every path.
		// Only the ledger is written: when its write fails, the old codes still
		// work, and nothing of accounts.toml changes.
		let held = self.hold_accounts_bounded()?;
		let account = held
			.row(name)
			.filter(|account| !held.removal_pending(name) && authorize(account))
			.ok_or_else(|| StoreError::NotFound(name.to_string()))?;
		let stored = account
			.totp_secret
			.as_deref()
			.ok_or_else(|| StoreError::Invalid(NO_FACTOR.to_string()))?;
		let secret = set_totp::try_open(&self.crypto, stored)
			.ok_or_else(|| StoreError::Invalid(SEALED.to_string()))?;
		let unsynced = self
			.factor_ledger()
			.install(&secret, set, None)
			.map_err(StoreError::Io)?;
		Ok(NewCodes { codes, unsynced })
	}

	/// Whether `name` has a secret that cannot be opened, so that removing it
	/// leaves its records in the file.
	pub(crate) fn factor_secret_unreadable(&self, name: &str) -> bool {
		self.dynamic(name)
			.and_then(|account| account.totp_secret)
			.is_some_and(|stored| set_totp::try_open(&self.crypto, &stored).is_none())
	}

	/// Drop the records of the secret kept as `stored`, which a reset took out
	/// of force, unless an account keeps that secret by now, the reset one
	/// included: the records belong to the secret, so they serve every account
	/// that holds it. Who holds it is read from `accounts.toml` under the
	/// accounts lock, which stays held until the records are gone. A failure is
	/// logged and the reset stands.
	pub(crate) fn forget_factor(&self, stored: &str) {
		let Some(secret) = set_totp::try_open(&self.crypto, stored) else {
			tracing::warn!(
				target: "epistle::auth",
				event = "totp.records.not_removed",
				"a replaced second factor cannot be opened, so its records stay"
			);
			return;
		};
		if let Err(error) = self.forget_replaced(&secret) {
			tracing::warn!(
				target: "epistle::auth",
				event = "totp.records.not_removed",
				error = %error,
				"the records of a replaced second factor could not be removed"
			);
		}
	}

	/// Drop everything kept for the second factor of the account `id` that
	/// held `name` and whose secret was kept as `stored`, for its removal. A
	/// record of another account that holds the name by now stays.
	pub(crate) fn forget_second_factor(
		&self,
		name: &str,
		id: Option<AccountId>,
		stored: Option<&str>,
	) -> Result<(), StoreError> {
		// Lock order: the accounts lock first, then the ledger lock. The
		// accounts lock also keeps the account that holds the name in place
		// until the records are decided and dropped, so that no enrolment of a
		// new holder of the name is written in between.
		let _lock = lock_bounded(&self.path).map_err(StoreError::Io)?;
		let ledger = self.factor_ledger();
		// The rows as the file holds them now: another process may have added
		// or removed an account since this one last loaded the file.
		let text = crate::directory_store::reload_api::read_state(&self.path)?;
		let parsed: crate::directory_store::DynamicFile =
			toml::from_str(&text).map_err(|error| {
				StoreError::Invalid(crate::storage::unparsable::unparsable(
					"accounts.toml",
					crate::storage::unparsable::toml_place(&text, &error),
				))
			})?;
		let accounts = crate::directory_store::normalize::file(parsed).accounts;
		// The account being removed is the one that held the name with `id`,
		// which is none for an account that had no identifier.
		let removed = |account: &DynamicAccount| account.name == name && account.id == id;
		let held = accounts.iter().any(|account| account.name == name);
		if let Some(secret) = stored.and_then(|stored| set_totp::try_open(&self.crypto, stored)) {
			// The records of a secret that another account still keeps stay.
			let kept = accounts.iter().any(|account| {
				!removed(account)
					&& account
						.totp_secret
						.as_deref()
						.and_then(|stored| set_totp::try_open(&self.crypto, stored))
						.as_deref()
						== Some(secret.as_str())
			});
			if !kept {
				ledger.forget(&secret)?;
			}
		}
		ledger.drop_pending(name, id, held)?;
		Ok(())
	}
}
