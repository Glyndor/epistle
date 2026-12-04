//! The version a stored vacation setting carries.
//!
//! `.vacation.json` holds the setting and, beside it, a UUID v7 `state`
//! minted for every write that changes the setting. JMAP reports that value
//! as the `state` of `VacationResponse`, so it changes with the content and with nothing else:
//! the file's modification time (which two writes can share, and which a
//! restore can rewind) plays no part. The file also carries the identifier of
//! the account it was written for (see `stamp`); one written for an account
//! that held another identifier reads as nothing stored. A file written before
//! the state existed keeps working; the first time it is read it is given a
//! state, once, under the lock, and keeps that state from then on.
//!
//! Every write and every read-modify-write takes an exclusive lock on
//! `.vacation.lock` in the account's directory, so `edit` can compare the
//! state a client expects with the one on disk and publish the change as one
//! step.

use std::fs;
use std::io;
use std::path::Path;

use uuid::Uuid;

use super::{VacationSetting, stamp, vacation_file};
use crate::directory_store::AccountId;
use crate::util::path_component::AccountName;

/// The file whose lock serialises the writes of one account's vacation
/// setting. It is a file of its own, so the setting is never taken for a lock.
const LOCK_FILE: &str = ".vacation.lock";

/// The state of an account that has no stored setting: the nil UUID, a value
/// no write ever mints. It stands for the disabled default only, so reusing
/// it never names two different settings.
const NEVER_WRITTEN: Uuid = Uuid::nil();

/// A setting together with the state it was published under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Versioned {
	/// The stored setting, or the disabled default when nothing is stored.
	pub setting: VacationSetting,
	/// The UUID of the write that published it (the nil UUID when none).
	pub state: Uuid,
}

/// How `edit` ended, besides the state it started from.
#[derive(Debug, PartialEq, Eq)]
pub enum EditResult<E> {
	/// The state the caller expected is not the stored one; nothing changed.
	Stale,
	/// The change function refused; nothing changed.
	Rejected(E),
	/// The change was accepted, and this is the state the setting has now: a
	/// new one when the setting changed, the unchanged one when it did not.
	Written(Uuid),
}

/// Take the account's vacation lock, creating the account directory when it
/// is not there yet. The lock is released when the returned file is dropped.
pub(super) fn lock(data_dir: &Path, account: &str) -> io::Result<fs::File> {
	let path = AccountName::new(account)?.root(data_dir)?.file(LOCK_FILE)?;
	if let Some(parent) = path.parent() {
		fs::create_dir_all(parent)?;
	}
	let file = fs::OpenOptions::new()
		.create(true)
		.truncate(false)
		.write(true)
		.open(path)?;
	// Waiting for another holder must not hold up a runtime worker.
	crate::util::blocking::may_block(|| file.lock())?;
	Ok(file)
}

/// Publish `setting` under `state` for the account `account_id`, owner-only,
/// through the store's crash-safe rename. The caller holds the lock.
pub(super) fn publish(
	data_dir: &Path,
	account: &str,
	setting: &VacationSetting,
	state: Uuid,
	account_id: Option<AccountId>,
) -> io::Result<()> {
	let path = vacation_file(data_dir, account)?;
	let bytes = stamp::encode(setting, state, account_id).map_err(io::Error::other)?;
	crate::storage::write_secret(&path, &bytes)
}

/// What an account with nothing stored holds.
fn nothing_stored() -> Versioned {
	Versioned {
		setting: VacationSetting::disabled(),
		state: NEVER_WRITTEN,
	}
}

/// The caller holds the lock: the setting and its state, giving a file that
/// has none its first state and writing it back (with the identifier it
/// already had, or none). A file written for another identifier than
/// `current` is not this account's and counts as nothing stored.
fn load(data_dir: &Path, account: &str, current: Option<AccountId>) -> io::Result<Versioned> {
	let path = vacation_file(data_dir, account)?;
	let bytes = match fs::read(&path) {
		Ok(bytes) => bytes,
		Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(nothing_stored()),
		Err(error) => return Err(error),
	};
	let Some(stored) = stamp::decode(&bytes, current).map_err(io::Error::other)? else {
		return Ok(nothing_stored());
	};
	match stored.state {
		Some(state) => Ok(Versioned {
			setting: stored.setting,
			state,
		}),
		None => {
			let state = Uuid::now_v7();
			publish(data_dir, account, &stored.setting, state, stored.account_id)?;
			Ok(Versioned {
				setting: stored.setting,
				state,
			})
		}
	}
}

/// Read the account's setting with its state. A missing file is the disabled
/// default under the nil state, as is one written for another account
/// identifier than the account holds now; a file written before states
/// existed is given one here (under the lock, once) and answers with it ever
/// after. A parse error is propagated.
pub fn read_versioned(data_dir: &Path, account: &str) -> io::Result<Versioned> {
	let current = crate::directory_store::current_id(account);
	let path = vacation_file(data_dir, account)?;
	match fs::read(&path) {
		Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(nothing_stored()),
		Err(error) => return Err(error),
		Ok(bytes) => match stamp::decode(&bytes, current).map_err(io::Error::other)? {
			None => return Ok(nothing_stored()),
			Some(stored) => {
				if let Some(state) = stored.state {
					return Ok(Versioned {
						setting: stored.setting,
						state,
					});
				}
			}
		},
	}
	let _lock = lock(data_dir, account)?;
	load(data_dir, account, current)
}

/// Read, check, change and publish the account's setting as one step under
/// the vacation lock, so two edits that name the same `expected` state cannot
/// both succeed.
///
/// `expected` is the client's `ifInState` (`None` for no condition); it is
/// compared with the stored state's text form. `change` gets the stored
/// setting and returns the one to publish, or the reason it refuses. The
/// result starts with the state found under the lock. A change that leaves the
/// setting as it is writes nothing and keeps the state. A file that cannot be
/// read is an error and is left as it is.
pub fn edit<E>(
	data_dir: &Path,
	account: &str,
	expected: Option<&str>,
	change: impl FnOnce(&VacationSetting) -> Result<VacationSetting, E>,
) -> io::Result<(Uuid, EditResult<E>)> {
	edit_as(
		data_dir,
		account,
		crate::directory_store::current_id(account),
		expected,
		change,
	)
}

/// [`edit`] for the account that holds the identifier `account_id`: a file
/// written for another one is not this account's and counts as nothing stored,
/// and what is published carries `account_id`.
pub(super) fn edit_as<E>(
	data_dir: &Path,
	account: &str,
	account_id: Option<AccountId>,
	expected: Option<&str>,
	change: impl FnOnce(&VacationSetting) -> Result<VacationSetting, E>,
) -> io::Result<(Uuid, EditResult<E>)> {
	let _lock = lock(data_dir, account)?;
	// A file that cannot be read or given its state is an error, never the
	// disabled default under the nil state: the client would be handed, and
	// could overwrite, data that is not there.
	let current = load(data_dir, account, account_id)?;
	let old = current.state;
	if expected.is_some_and(|expected| expected != old.to_string()) {
		return Ok((old, EditResult::Stale));
	}
	match change(&current.setting) {
		Err(error) => Ok((old, EditResult::Rejected(error))),
		Ok(next) if next == current.setting => Ok((old, EditResult::Written(old))),
		Ok(next) => {
			let state = Uuid::now_v7();
			publish(data_dir, account, &next, state, account_id)?;
			Ok((old, EditResult::Written(state)))
		}
	}
}
