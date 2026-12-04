//! Giving a vacation setting that predates the account identifier the one its
//! account holds now.

use std::fs;
use std::io;
use std::path::Path;

use uuid::Uuid;

use super::{stamp, vacation_file, versioned};
use crate::directory_store::AccountId;

/// Whether the file at `path` is a setting that names no account, so it can
/// be filled. A file that is not there is not.
fn unclaimed(path: &Path) -> io::Result<bool> {
	let bytes = match fs::read(path) {
		Ok(bytes) => bytes,
		Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
		Err(error) => return Err(error),
	};
	let stored = stamp::decode(&bytes, None).map_err(io::Error::other)?;
	Ok(stored.is_some_and(|stored| stored.account_id.is_none()))
}

/// Write `id` into the vacation setting of `account` when the setting is
/// there and holds no identifier, and say whether it did. The setting, its
/// state and every other key stay as they are; a file without a state is given
/// one, as a read would. The account's directory is never created: an account
/// that has no setting is skipped before the lock is taken.
pub fn fill_account_id(data_dir: &Path, account: &str, id: AccountId) -> io::Result<bool> {
	let path = vacation_file(data_dir, account)?;
	if !unclaimed(&path)? {
		return Ok(false);
	}
	let _lock = versioned::lock(data_dir, account)?;
	// Looked at again under the lock: a write may have come in between.
	let bytes = match fs::read(&path) {
		Ok(bytes) => bytes,
		Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
		Err(error) => return Err(error),
	};
	let Some(stored) = stamp::decode(&bytes, None).map_err(io::Error::other)? else {
		return Ok(false);
	};
	if stored.account_id.is_some() {
		return Ok(false);
	}
	let state = stored.state.unwrap_or_else(Uuid::now_v7);
	versioned::publish(data_dir, account, &stored.setting, state, Some(id))?;
	Ok(true)
}
