//! Deleting what an account owns from the on-disk store: its partition, and
//! the blobs of the shared pool older versions wrote that its `.owner` sidecar
//! names. Every failure to read or delete is an error; a walk that could not
//! look is never taken for a store with nothing in it.

use std::io::ErrorKind;
use std::path::Path;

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
	let partitioned = if blob_path::partition_of(data_dir, account)?.is_ours() {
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
	crate::pause::at("blob_purge_checked", &data_dir.display().to_string());
	std::fs::remove_dir_all(&dir)?;
	Ok(payloads)
}

/// The blobs of the shared pool, flat and sharded, whose `.owner` names the
/// account and whose `.owner-id`, when there is one, is its identifier: the
/// payload and its sidecars, `.owner` last. One with no owner recorded is served to
/// nobody and is not this account's to delete.
pub(super) fn shared(data_dir: &Path, account: &BlobAccount) -> std::io::Result<u64> {
	shared_with(data_dir, account, |path| std::fs::remove_file(path))
}

/// [`shared`] with the removal of one file given by the caller.
///
/// A pass cut at any step is finished by the next one: the payload goes before
/// its records, `.owner` goes last, and an `.owner` left without a payload is
/// still found. The count is of the payloads removed.
fn shared_with(
	data_dir: &Path,
	account: &BlobAccount,
	mut remove: impl FnMut(&Path) -> std::io::Result<()>,
) -> std::io::Result<u64> {
	let mut remove = |path: &Path| match remove(path) {
		Ok(()) => Ok(true),
		Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
		Err(error) => Err(error),
	};
	let mut found = blob_path::try_walk_shared(data_dir)?;
	for (id, payload) in blob_path::try_walk_shared_owners(data_dir)? {
		if !blob_path::read_path(data_dir, id, "").try_exists()? {
			found.push((id, payload));
		}
	}
	let mut removed = 0;
	for (id, payload) in found {
		let Some((owner, recorded)) = blob_path::shared_owner(data_dir, &payload, id)? else {
			continue;
		};
		if recorded != account.as_str().as_bytes() {
			continue;
		}
		if !blob_path::shared_is_ours(data_dir, &payload, id, account)? {
			continue;
		}
		for suffix in &blob_path::SUFFIXES[..3] {
			let gone = remove(&blob_path::sidecar_path(&payload, suffix))?;
			removed += u64::from(gone && suffix.is_empty());
		}
		// The `.owner` of a flat payload may be the sharded one. A pass cut
		// after that payload leaves its sidecars at the flat location, and the
		// `.owner-id` there says whose they are, so it goes last.
		let flat = blob_path::blob_root(data_dir).join(id.to_string());
		if flat != payload
			&& !flat.try_exists()?
			&& !blob_path::sidecar_path(&flat, ".owner").try_exists()?
			&& account.id().is_some()
			&& blob_path::shared_owner_id(&flat, id)? == account.id()
		{
			for suffix in [".type", blob_path::OWNER_ID_SUFFIX] {
				remove(&blob_path::sidecar_path(&flat, suffix))?;
			}
		}
		remove(&owner)?;
	}
	Ok(removed)
}

#[cfg(test)]
mod tests;
