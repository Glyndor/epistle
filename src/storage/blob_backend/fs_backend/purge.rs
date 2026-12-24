//! Deleting what an account owns from the on-disk store: its partition, and
//! the blobs of the shared pool older versions wrote that its `.owner` sidecar
//! names. Every failure to read or delete is an error; a walk that could not
//! look is never taken for a store with nothing in it.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use super::BlobAccount;
use crate::api::jmap::blob_path;

/// Delete the blobs of `account` from the shared pool, and its partition when
/// the partition is its own, and say how many payloads went.
///
/// The two are decided apart. A partition that records another account's
/// identifier holds that account's blobs, so it is left alone; the shared pool
/// is not part of that partition, and the blobs there whose `.owner` names this
/// account are removed whatever the partition records.
pub(super) fn account(data_dir: &Path, account: &BlobAccount) -> std::io::Result<u64> {
	let partitioned = if blob_path::partition_of(data_dir, account).is_ours() {
		partition(data_dir, account)?
	} else {
		0
	};
	Ok(partitioned + shared(data_dir, account)?)
}

/// The account's own partition. A link at its name, or a file where the
/// directory should be, is refused rather than followed.
fn partition(data_dir: &Path, account: &BlobAccount) -> std::io::Result<u64> {
	let dir = match blob_path::account_dir(data_dir, account) {
		Ok(dir) => dir,
		Err(error) if error.kind() == ErrorKind::NotFound => return Ok(0),
		Err(error) => return Err(error),
	};
	match std::fs::symlink_metadata(&dir) {
		Ok(meta) if meta.file_type().is_symlink() => {
			return Err(std::io::Error::new(
				ErrorKind::InvalidInput,
				"refusing to follow a symlink at the blob partition",
			));
		}
		Ok(meta) if !meta.is_dir() => {
			return Err(std::io::Error::new(
				ErrorKind::InvalidInput,
				"the blob partition is not a directory",
			));
		}
		Ok(_) => {}
		Err(error) if error.kind() == ErrorKind::NotFound => return Ok(0),
		Err(error) => return Err(error),
	}
	let payloads = blob_path::walk_account(data_dir, account).len() as u64;
	std::fs::remove_dir_all(&dir)?;
	Ok(payloads)
}

/// The blobs of the shared pool, flat and sharded, whose `.owner` names the
/// account: payload, `.type` and `.owner`. One with no owner recorded is
/// served to nobody and is not this account's to delete.
fn shared(data_dir: &Path, account: &BlobAccount) -> std::io::Result<u64> {
	let mut removed = 0;
	for (_, payload) in blob_path::try_walk_shared(data_dir)? {
		let owner = sidecar(&payload, ".owner");
		let recorded = match std::fs::read(&owner) {
			Ok(bytes) => bytes,
			Err(error) if error.kind() == ErrorKind::NotFound => continue,
			Err(error) => return Err(error),
		};
		if recorded != account.as_str().as_bytes() {
			continue;
		}
		for path in [sidecar(&payload, ".type"), payload, owner] {
			match std::fs::remove_file(&path) {
				Ok(()) => {}
				Err(error) if error.kind() == ErrorKind::NotFound => {}
				Err(error) => return Err(error),
			}
		}
		removed += 1;
	}
	Ok(removed)
}

/// The sidecar of the payload at `payload`: the same path with `suffix`.
fn sidecar(payload: &Path, suffix: &str) -> PathBuf {
	let mut name = payload.as_os_str().to_owned();
	name.push(suffix);
	PathBuf::from(name)
}
