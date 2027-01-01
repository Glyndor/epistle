//! Recording the identifier of each account in the on-disk store that predates
//! it: the `.owner-id` sidecar of a shared blob, and the marker of a partition
//! that has none. Nothing is moved and no payload changes. A second pass after
//! a complete one writes nothing, and a pass may run while blobs are read and
//! written.
//!
//! One record that names an identifier is replaced: the marker of a partition
//! with no payload, when no account holds the identifier it names, gets that
//! of the present holder of the name. An account removal takes its marker
//! away, so this is only for what a race or a cut left behind. An upload is
//! refused until then.
//!
//! No mark records that a pass finished, so every start walks the pool again:
//! a mark could not tell that there is nothing left. An account can get its
//! identifier later, a directory may not have answered, and an older release
//! run after the mark writes blobs with no record.

use std::collections::{HashMap, HashSet};
use std::io::ErrorKind;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use uuid::Uuid;

use crate::api::jmap::blob_path;
use crate::directory_store::AccountId;
use crate::storage::BlobAccount;
use crate::storage::blob_backend::{RetiredCheck, confirmed};

/// Record what the accounts hold now. Returns how many records were written.
///
/// An entry that cannot be recorded is skipped and counted in one warning, so
/// that it does not keep the ones after it from being recorded. The pass ends
/// with an error when the pool itself cannot be read, and when `stop` cuts it
/// short, which it looks at between accounts and between blobs.
pub(super) fn run(
	data_dir: &Path,
	accounts: &[(String, AccountId)],
	whole: bool,
	stop: &AtomicBool,
	check: Option<&RetiredCheck>,
) -> std::io::Result<u64> {
	let live: HashSet<AccountId> = accounts.iter().map(|(_, id)| *id).collect();
	let mut tally = Tally::default();
	for (name, id) in accounts {
		stopped(stop)?;
		let Some(account) = BlobAccount::new_with_id(name, Some(*id)) else {
			continue;
		};
		tally.add(
			data_dir,
			partition(data_dir, &account, whole.then_some(&live), check),
		)?;
	}
	shared(data_dir, accounts, stop, &mut tally)?;
	crate::storage::blob_backend::warn_skipped(tally.skipped);
	Ok(tally.written)
}

/// What a pass has done so far.
#[derive(Default)]
struct Tally {
	written: u64,
	skipped: u64,
}

impl Tally {
	/// Count what became of one entry. A failure is counted and passed over,
	/// unless the pool cannot be read either, which ends the pass.
	fn add(&mut self, data_dir: &Path, entry: std::io::Result<u64>) -> std::io::Result<()> {
		match entry {
			Ok(written) => self.written += written,
			Err(_) => {
				crate::util::fs_walk::rooted::read_dir(data_dir, blob_path::blob_root(data_dir))?;
				self.skipped += 1;
			}
		}
		Ok(())
	}
}

/// The error that ends a pass once the server is stopping.
fn stopped(stop: &AtomicBool) -> std::io::Result<()> {
	if stop.load(Ordering::Relaxed) {
		return Err(ErrorKind::Interrupted.into());
	}
	Ok(())
}

/// Give the partition of `account` its marker, when the partition exists and
/// has none and holds a payload. A marker that names another identifier is
/// replaced when the partition holds no payload and that identifier is not in
/// `live`, the identifiers of every account; `None` when they could not be
/// read whole. `check` is asked again right before. Otherwise it is left alone
/// and the partition is named in a warning.
fn partition(
	data_dir: &Path,
	account: &BlobAccount,
	live: Option<&HashSet<AccountId>>,
	check: Option<&RetiredCheck>,
) -> std::io::Result<u64> {
	let dir = match blob_path::account_dir(data_dir, account) {
		Ok(dir) => dir,
		Err(error) if error.kind() == ErrorKind::NotFound => return Ok(0),
		Err(error) => return Err(error),
	};
	if !dir.is_dir() {
		return Ok(0);
	}
	let written = match blob_path::checked_partition_id(data_dir, account)? {
		None => {
			blob_path::holds_payload(data_dir, account)?
				&& blob_path::claim_partition(data_dir, account)?
		}
		Some(standing) if Some(standing) == account.id() => false,
		Some(standing) => {
			let retired = live.is_some_and(|live| !live.contains(&standing))
				&& !blob_path::holds_payload(data_dir, account)?
				&& confirmed(check, account, standing);
			if retired {
				crate::pause::at("blob_marker_checked", &data_dir.display().to_string());
			}
			let replaced = retired && blob_path::replace_marker(data_dir, account, standing)?;
			if !replaced {
				crate::storage::blob_backend::warn_kept(account);
			}
			replaced
		}
	};
	Ok(u64::from(written))
}

/// Give each shared blob whose `.owner` names one of the accounts its
/// `.owner-id`, when it has none. The payload and `.owner` are not touched.
fn shared(
	data_dir: &Path,
	accounts: &[(String, AccountId)],
	stop: &AtomicBool,
	tally: &mut Tally,
) -> std::io::Result<()> {
	let holders: HashMap<&str, AccountId> = accounts
		.iter()
		.map(|(name, id)| (name.as_str(), *id))
		.collect();
	let (found, unreadable) = blob_path::walk_shared_noting(data_dir);
	if let Some(error) = unreadable {
		tally.add(data_dir, Err(error))?;
	}
	for (id, payload) in found {
		stopped(stop)?;
		tally.add(data_dir, shared_blob(data_dir, id, &payload, &holders))?;
	}
	Ok(())
}

/// Give the shared blob at `payload` its `.owner-id`, when it has none and its
/// `.owner` names one of `holders`.
fn shared_blob(
	data_dir: &Path,
	id: Uuid,
	payload: &Path,
	holders: &HashMap<&str, AccountId>,
) -> std::io::Result<u64> {
	let Some((_, owner)) = blob_path::shared_owner(data_dir, payload, id)? else {
		return Ok(0);
	};
	let Some(holder) = std::str::from_utf8(&owner)
		.ok()
		.and_then(|name| holders.get(name))
	else {
		return Ok(0);
	};
	if blob_path::shared_owner_id(payload, id)?.is_some() {
		return Ok(0);
	}
	Ok(u64::from(record_holder(payload, id, *holder)?))
}

/// Write the `.owner-id` of the shared blob at `payload` and say whether it
/// stays. It is taken back when the payload is gone after the write: a purge
/// removes the payload before this record, so one that ran beside the write
/// either removes the record itself or has removed the payload by now.
pub(in crate::storage::blob_backend) fn record_holder(
	payload: &Path,
	id: Uuid,
	holder: AccountId,
) -> std::io::Result<bool> {
	let sidecar = payload.with_file_name(format!("{id}{}", blob_path::OWNER_ID_SUFFIX));
	crate::storage::write_secret(&sidecar, format!("{holder}\n").as_bytes())?;
	if payload.try_exists()? {
		return Ok(true);
	}
	match std::fs::remove_file(&sidecar) {
		Ok(()) => Ok(false),
		Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
		Err(error) => Err(error),
	}
}
