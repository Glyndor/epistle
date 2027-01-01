//! The identifier markers of the accounts whose directory appeared while the
//! server runs.
//!
//! The start writes the marker of every account that has a directory and no
//! marker. A directory made later, by the first delivery or an upload, has no
//! marker until the next start, so the pass below runs periodically and
//! writes the markers that are missing. Its test of a candidate is the same
//! one the start uses: the marker is absent, the directory is there, and the
//! registry still holds the same live identifier under the lock of
//! `accounts.toml`.

use std::path::Path;

use super::AccountId;
use super::marker::{self, Marker};
use super::registry::{self, Registry, Source};
use crate::directory_store::{AccountStore, StoreError};
use crate::storage::lock::{FileLock, is_busy};
use crate::storage::locked::lock_path;

/// The point where a test holds the pass between reading the registries and
/// taking the lock, with the data directory as the key.
const BETWEEN_THE_READINGS: &str = "account_markers_between_the_readings";

/// The point where a test holds the pass after it verified its candidates and
/// before the markers are installed, with the data directory as the key.
const AFTER_THE_VERIFICATION: &str = "account_markers_after_the_verification";

/// An account that may need its marker: its name, and the source and
/// identifier its registry entry had when it was read.
type Candidate = (String, Source, AccountId);

/// Whether an entry of `source` lives in the external registry.
fn is_external(source: Source) -> bool {
	matches!(source, Source::Sql | Source::Ldap)
}

/// The local registry and the external one. An external registry that cannot
/// be read is left out, and its accounts wait for the start, which already
/// warns about it; this pass runs every minute, so it does not warn again.
fn registries(data_dir: &Path) -> std::io::Result<(Registry, Option<Registry>)> {
	let local = Registry::load(&registry::path(data_dir))?;
	let external = match Registry::load(&registry::external_path(data_dir)) {
		Ok(external) => Some(external),
		Err(error) => {
			tracing::debug!(%error, "the external account identifier registry cannot be read; its accounts wait for the next start");
			None
		}
	};
	Ok((local, external))
}

/// The identifier the live entry of `name` from `source` holds, if any. A
/// retired identifier is never live.
fn live_id(
	local: &Registry,
	external: Option<&Registry>,
	source: Source,
	name: &str,
) -> Option<AccountId> {
	let table = match source {
		Source::Sql | Source::Ldap => external?,
		Source::Dynamic | Source::Static => local,
	};
	table.live(source, name).map(|entry| entry.id)
}

/// Whether there is no marker file at all. One `lstat` is enough to skip an
/// account that has its marker, which is most of them; an account that has
/// no marker file is then checked with [`marker::read`] under the lock.
fn marker_file_missing(data_dir: &Path, name: &str) -> bool {
	marker::path(data_dir, name).is_ok_and(|path| {
		matches!(
			std::fs::symlink_metadata(&path),
			Err(error) if error.kind() == std::io::ErrorKind::NotFound
		)
	})
}

/// The candidates of the first reading: every live entry of both registries
/// whose marker file is missing and whose directory is there.
///
/// The cheap questions come first, so the cost is one `lstat` per entry. An
/// account with no directory, which never received mail, also has no marker
/// file, so it costs one more `stat` in [`marker::has_directory`]. The live
/// check walks the registry, and it runs only for the few entries left.
fn candidates(data_dir: &Path) -> std::io::Result<Vec<Candidate>> {
	let (local, external) = registries(data_dir)?;
	let entries = local.accounts.iter().chain(
		external
			.iter()
			.flat_map(|registry| registry.accounts.iter()),
	);
	let mut found = Vec::new();
	for entry in entries {
		if !marker_file_missing(data_dir, &entry.name)
			|| !marker::has_directory(data_dir, &entry.name)
		{
			continue;
		}
		if live_id(&local, external.as_ref(), entry.source, &entry.name) == Some(entry.id) {
			found.push((entry.name.clone(), entry.source, entry.id));
		}
	}
	Ok(found)
}

impl AccountStore {
	/// Write the marker of every account that has a directory and no marker,
	/// with the identifier the registry holds for it under the lock of
	/// `accounts.toml`, and for an external account also under the lock of the
	/// external registry, held from its read until the markers are installed;
	/// answers how many were written. An external account whose registry is
	/// locked by another is left for the next pass. A directory that is a
	/// link of another identifier, and a marker that is unreadable or holds
	/// another identifier, are left as they are for the start to judge.
	///
	/// A marker written while the server runs is safe for the readers: the
	/// ACL and folder-role checks compare it only with an owner they recorded,
	/// and it holds the identifier the registry gives that account now. The
	/// folder itself moves under `by-id` only at the next start, as it does for
	/// an account the start marks.
	///
	/// `accounts.toml` is never rewritten, and the lock is taken only when there
	/// is a candidate.
	///
	/// # Errors
	/// When the registry cannot be read or the lock cannot be taken in time.
	pub(crate) fn mark_new_directories(&self) -> Result<usize, StoreError> {
		let data_dir = self.data_dir();
		let candidates = candidates(data_dir).map_err(StoreError::Io)?;
		if candidates.is_empty() {
			return Ok(0);
		}
		crate::pause::at(BETWEEN_THE_READINGS, &data_dir.to_string_lossy());
		// `accounts.toml` first, then the external registry: the order every
		// taker of both follows.
		let _lock = FileLock::acquire_bounded(&lock_path(&self.path)).map_err(StoreError::Io)?;
		let external_lock = if candidates.iter().any(|(_, source, _)| is_external(*source)) {
			match FileLock::acquire_bounded(&lock_path(&registry::external_path(data_dir))) {
				Ok(lock) => Some(lock),
				Err(error) if is_busy(&error) => None,
				Err(error) => return Err(StoreError::Io(error)),
			}
		} else {
			None
		};
		let candidates: Vec<Candidate> = candidates
			.into_iter()
			.filter(|(_, source, _)| external_lock.is_some() || !is_external(*source))
			.collect();
		let (local, external) = registries(data_dir).map_err(StoreError::Io)?;
		let mut verified: Vec<(String, AccountId)> = Vec::new();
		for (name, source, id) in candidates {
			if live_id(&local, external.as_ref(), source, &name) != Some(id) {
				continue;
			}
			if marker::read(data_dir, &name) != Marker::Absent
				|| !marker::has_directory(data_dir, &name)
				|| verified.iter().any(|(done, _)| *done == name)
			{
				continue;
			}
			verified.push((name, id));
		}
		crate::pause::at(AFTER_THE_VERIFICATION, &data_dir.to_string_lossy());
		Ok(marker::install_all(data_dir, &verified))
	}
}
