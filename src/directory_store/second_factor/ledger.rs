//! `second_factor.toml`, read and written under its cross-process lock, so the
//! server and the command line see one another's writes and of two uses of one
//! code at once exactly one wins.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::pending::Pending;
use super::recovery::RecoverySet;
use crate::directory_store::credential_reset::hash_digest;
use crate::storage::lock::{FileLock, is_busy};
use crate::storage::locked::lock_path;
use crate::storage::{renamed, write_secret};
use crate::util::blocking::may_block;

/// The file, in the data directory.
pub const FILE_NAME: &str = "second_factor.toml";

/// How long a write of the records waits for their lock before it gives up.
pub(crate) const LOCK_WAIT: Duration = Duration::from_secs(5);

#[derive(Debug, Default, Serialize, Deserialize)]
pub(super) struct State {
	/// By the digest of the factor's secret.
	#[serde(default)]
	factors: BTreeMap<String, Factor>,
	/// The secrets that wait for their first code, by account name.
	#[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
	pub(super) pending: BTreeMap<String, Pending>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct Factor {
	/// The latest time step a code was accepted at.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	last_step: Option<u64>,
	#[serde(default, skip_serializing_if = "Option::is_none")]
	recovery: Option<RecoverySet>,
}

impl Factor {
	/// Whether a code of `step` was not accepted yet, nor one after it.
	fn admits(&self, step: u64) -> bool {
		self.last_step.is_none_or(|last| step > last)
	}
}

/// The second-factor records of one data directory.
#[derive(Debug, Clone)]
pub struct FactorLedger {
	path: PathBuf,
}

impl FactorLedger {
	/// The records kept in `data_dir`.
	pub(crate) fn new(data_dir: &Path) -> Self {
		Self {
			path: data_dir.join(FILE_NAME),
		}
	}

	pub(super) fn load(&self) -> std::io::Result<State> {
		match std::fs::read_to_string(&self.path) {
			Ok(text) => parse(&text),
			Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(State::default()),
			Err(error) => Err(error),
		}
	}

	/// Whether the records can be read; a file that is not there can.
	pub(crate) fn check(&self) -> std::io::Result<()> {
		self.load().map(|_| ())
	}

	/// Take the lock of the records, waiting at most [`LOCK_WAIT`]. A timeout is
	/// an `io::ErrorKind::TimedOut` error, which the API answers as busy.
	///
	/// Lock order: the accounts lock is taken before this one, in every path.
	/// This lock is never held while the accounts lock is awaited.
	fn lock(&self) -> std::io::Result<FileLock> {
		lock_bounded(&self.path)
	}

	/// Run `change` on the records as they are under the lock, and write them
	/// when it answers something, or when a waiting secret expired: every
	/// write drops those, so a secret nobody confirmed does not stay on disk.
	pub(super) fn edit<R>(
		&self,
		change: impl FnOnce(&mut State) -> Option<R>,
	) -> std::io::Result<Option<R>> {
		match self.edit_written(change)? {
			(_, Some(unsynced)) => Err(unsynced),
			(made, None) => Ok(made),
		}
	}

	/// [`Self::edit`] that tells a write that did not happen, the error, from
	/// one that is in force but could not be made durable, answered beside
	/// what the change made.
	pub(super) fn edit_written<R>(
		&self,
		change: impl FnOnce(&mut State) -> Option<R>,
	) -> std::io::Result<(Option<R>, Option<std::io::Error>)> {
		may_block(|| {
			let _lock = self.lock()?;
			let mut state = self.load()?;
			let before = state.pending.len();
			state.pending.retain(|_, waiting| waiting.alive());
			let expired = state.pending.len() != before;
			let made = change(&mut state);
			let mut unsynced = None;
			if made.is_some() || expired {
				match write_secret(&self.path, serialize(&state)?.as_bytes()) {
					Err(error) if renamed(&error) => unsynced = Some(error),
					written => written?,
				}
			}
			Ok((made, unsynced))
		})
	}

	/// Whether a code of `step` of `secret` can still be accepted. An error
	/// means the records could not be read: the code was not judged.
	pub(crate) fn is_fresh(&self, secret: &str, step: u64) -> std::io::Result<bool> {
		let state = self.load().inspect_err(unusable)?;
		Ok(state
			.factors
			.get(&hash_digest(secret))
			.is_none_or(|factor| factor.admits(step)))
	}

	/// Accept the code of `step`: `false` when one of that step or a later one
	/// was accepted already. An error means the records could not be read or
	/// written, or the lock was not taken in time: the code was not judged.
	/// A write that was in place but could not be made durable is a spend that
	/// stands: the records say the step is used, so it is used, and the warning
	/// only says it may not survive a power failure.
	pub(crate) fn spend_step(&self, secret: &str, step: u64) -> std::io::Result<bool> {
		let (spent, unsynced) = self
			.edit_written(|state| {
				let factor = state.factors.entry(hash_digest(secret)).or_default();
				factor.admits(step).then(|| factor.last_step = Some(step))
			})
			.inspect_err(unusable)?;
		if let Some(error) = unsynced {
			tracing::warn!(
				target: "epistle::auth",
				event = "totp.records.not_durable",
				error = %error,
				"the time step was used up, but the records may not survive a power failure"
			);
		}
		Ok(spent.is_some())
	}

	/// The stored hash of the unused recovery code `code` of `secret`. It costs
	/// one password hash whatever the answer is, records that cannot be read
	/// included, which answer an error: the code was not judged.
	pub(crate) fn match_code(&self, secret: &str, code: &str) -> std::io::Result<Option<String>> {
		let state = self.load().inspect_err(unusable);
		let set = state
			.as_ref()
			.ok()
			.and_then(|state| state.factors.get(&hash_digest(secret)))
			.and_then(|factor| factor.recovery.as_ref());
		let found = RecoverySet::find(set, code);
		state.map(|_| found)
	}

	/// Use up the code [`Self::match_code`] found, and answer how many are
	/// left. `Ok(None)` when somebody else used it first; an error when the
	/// records could not be read or written, or the lock was not taken in time.
	/// A write that was in place but could not be made durable is a spend that
	/// stands: the code is gone from the records, so it is gone.
	pub(crate) fn spend_code(&self, secret: &str, hash: &str) -> std::io::Result<Option<usize>> {
		let (left, unsynced) = self
			.edit_written(|state| {
				let set = state
					.factors
					.get_mut(&hash_digest(secret))?
					.recovery
					.as_mut()?;
				let at = set.codes.iter().position(|stored| stored == hash)?;
				set.codes.remove(at);
				set.used += 1;
				Some(set.codes.len())
			})
			.inspect_err(unusable)?;
		if let Some(error) = unsynced {
			tracing::warn!(
				target: "epistle::auth",
				event = "totp.records.not_durable",
				error = %error,
				"the recovery code was used up, but the records may not survive a power failure"
			);
		}
		Ok(left)
	}

	/// The codes left and used of `secret`, when a set was issued for it. An
	/// error when the file cannot be read, or when the set has a cost out of
	/// bounds, which [`Self::check`] tells apart.
	pub(crate) fn codes(&self, secret: &str) -> std::io::Result<Option<(usize, u32)>> {
		let state = self.load()?;
		let Some(set) = state
			.factors
			.get(&hash_digest(secret))
			.and_then(|factor| factor.recovery.as_ref())
		else {
			return Ok(None);
		};
		if !set.usable() {
			return Err(std::io::Error::new(
				std::io::ErrorKind::InvalidData,
				"the stored argon2 cost of the recovery codes is out of bounds, so none of them \
				 works: make a new set with `epistle account 2fa recovery regenerate`",
			));
		}
		Ok(Some((set.codes.len(), set.used)))
	}

	/// Keep `set` as the codes of `secret` in place of any other; `step` is the
	/// step of the code that confirmed the secret, and the latest step the
	/// secret was accepted at stays the later of the two. The set is in force
	/// when this answers; an error beside it says it could not be made durable.
	pub(super) fn install(
		&self,
		secret: &str,
		set: RecoverySet,
		step: Option<u64>,
	) -> std::io::Result<Option<std::io::Error>> {
		let (_, unsynced) = self.edit_written(|state| {
			let factor = state.factors.entry(hash_digest(secret)).or_default();
			factor.last_step = factor.last_step.max(step);
			factor.recovery = Some(set);
			Some(())
		})?;
		Ok(unsynced)
	}

	/// [`Self::install`] that also answers what it replaced, to put it back with
	/// [`Undo::restore`] when the change it was made for fails.
	pub(super) fn install_undoable(
		&self,
		secret: &str,
		set: RecoverySet,
		step: Option<u64>,
	) -> std::io::Result<(Undo, Option<std::io::Error>)> {
		let digest = hash_digest(secret);
		let (made, unsynced) = self.edit_written(|state| {
			let prior = state.factors.get(&digest).cloned();
			let factor = state.factors.entry(digest.clone()).or_default();
			factor.last_step = factor.last_step.max(step);
			factor.recovery = Some(set);
			Some((prior, factor.clone()))
		})?;
		let (prior, written) = made.unwrap_or_default();
		let undo = Undo {
			ledger: self.clone(),
			digest,
			prior,
			written: Some(written),
		};
		Ok((undo, unsynced))
	}

	/// Drop the step and the codes of `secret`, and answer what was dropped, if
	/// anything. Writes nothing when there are none.
	pub(crate) fn forget_undoable(&self, secret: &str) -> std::io::Result<Option<Undo>> {
		let digest = hash_digest(secret);
		let dropped = self.edit(|state| state.factors.remove(&digest))?;
		Ok(dropped.map(|factor| Undo {
			ledger: self.clone(),
			digest,
			prior: Some(factor),
			written: None,
		}))
	}

	/// Drop the step and the codes of `secret`. Writes nothing when there are
	/// none.
	pub(super) fn forget(&self, secret: &str) -> std::io::Result<()> {
		self.forget_undoable(secret).map(|_| ())
	}

	/// Put back `prior` as the factor of `digest`, or none when `prior` is none,
	/// but only while the factor is still `written`: a change made since then
	/// (a sign-in that took a step, say) is kept.
	fn put_factor_if(
		&self,
		digest: &str,
		written: Option<&Factor>,
		prior: Option<Factor>,
	) -> std::io::Result<()> {
		self.edit(|state| {
			if state.factors.get(digest) == written {
				match prior {
					Some(factor) => state.factors.insert(digest.to_string(), factor),
					None => state.factors.remove(digest),
				};
			}
			Some(())
		})?;
		Ok(())
	}
}

/// The factor a change replaced, to put back when the change it was made for
/// failed. Restoring writes only this factor, so it does not touch the records
/// of other secrets, and only while it still holds the value the change wrote.
#[derive(Debug)]
pub(crate) struct Undo {
	ledger: FactorLedger,
	digest: String,
	prior: Option<Factor>,
	/// The factor as the change left it; none when the change removed it.
	written: Option<Factor>,
}

impl Undo {
	/// Put the factor back as it was before the change, unless it changed since.
	pub(crate) fn restore(self) -> std::io::Result<()> {
		self.ledger
			.put_factor_if(&self.digest, self.written.as_ref(), self.prior)
	}
}

/// Take the lock of the records kept in `path`, waiting at most [`LOCK_WAIT`].
/// A timeout is an `io::ErrorKind::TimedOut` error, which the API answers as busy.
pub(crate) fn lock_bounded(path: &Path) -> std::io::Result<FileLock> {
	let path = lock_path(path);
	may_block(|| FileLock::acquire_within(&path, LOCK_WAIT)).map_err(|error| {
		if is_busy(&error) {
			std::io::Error::new(
				std::io::ErrorKind::TimedOut,
				"the second-factor records are busy",
			)
		} else {
			error
		}
	})
}

fn parse(text: &str) -> std::io::Result<State> {
	toml::from_str(text).map_err(|error| {
		std::io::Error::new(
			std::io::ErrorKind::InvalidData,
			crate::storage::unparsable::unparsable(
				FILE_NAME,
				crate::storage::unparsable::toml_place(text, &error),
			),
		)
	})
}

fn serialize(state: &State) -> std::io::Result<String> {
	toml::to_string_pretty(state)
		.map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error.to_string()))
}

/// Log records that cannot be used, and answer the refusal.
fn unusable(error: &std::io::Error) {
	tracing::warn!(
		target: "epistle::auth",
		event = "totp.records.unusable",
		error = %error,
		"the second-factor records cannot be used; sign-ins that need a code are not judged"
	);
}
