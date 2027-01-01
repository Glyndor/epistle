//! Taking back the identifiers the registry lost, deleted or replaced by an
//! older copy, from what the data directory holds: the link of the account, the
//! row in `accounts.toml`, the name its folder records and the marker in it.

use std::path::Path;

use super::marker::{self, Marker};
use super::registry::{self, Registry, Source};
use super::{AccountId, layout};
use crate::directory_store::DynamicAccount;
use crate::util::path_component::{BY_ID, linked_id};

/// The file that keeps, in the folder itself, that its identifier was retired,
/// so that a registry that forgot it cannot give the folder out again.
const RETIRED: &str = ".retired";

pub(super) fn is_retired(folder: &Path) -> bool {
	std::fs::symlink_metadata(folder.join(RETIRED)).is_ok()
}

/// Mark the folders of the identifiers `registry` retired, as a best effort.
pub(super) fn mark_retired(data_dir: &Path, registry: &Registry) {
	let by_id = data_dir.join("accounts").join(BY_ID);
	for stone in &registry.tombstones {
		let folder = by_id.join(stone.id.to_string());
		let real = std::fs::symlink_metadata(&folder).is_ok_and(|meta| meta.is_dir());
		if real
			&& !is_retired(&folder)
			&& let Err(error) = crate::storage::write_secret(&folder.join(RETIRED), b"")
		{
			tracing::warn!(%error, "cannot mark the folder of a retired identifier");
		}
	}
}

/// [`mark_retired`] for the registry of the external directories, which
/// [`run`] reports when it cannot be read.
pub(super) fn mark_external_retired(data_dir: &Path) {
	if let Ok(external) = Registry::load(&registry::external_path(data_dir)) {
		mark_retired(data_dir, &external);
	}
}

/// Give `registry` back the identifier of each account whose folder shows it:
/// the folder records the name, the identifier is retired nowhere and listed
/// for nobody, and the link (with the row, for an account of `accounts.toml`)
/// leads to it. An entry is replaced only by a newer identifier, which is what
/// an older copy of the registry lacks. Returns how many were taken back.
pub(super) fn run(
	data_dir: &Path,
	dynamic: &[DynamicAccount],
	static_names: &[String],
	registry: &mut Registry,
	now: &str,
) -> usize {
	let accounts = data_dir.join("accounts");
	let names = dynamic
		.iter()
		.map(|account| (account.name.as_str(), Source::Dynamic, account.id))
		.chain(
			static_names
				.iter()
				.map(|name| (name.as_str(), Source::Static, None)),
		);
	// The identifiers of SQL and LDAP accounts are listed apart, and none of
	// them is a local account's to take back.
	let external = Registry::load(&registry::external_path(data_dir))
		.inspect_err(|error| {
			tracing::warn!(
				%error,
				"the registry of the external directories cannot be read; no account identifier is taken back from a folder"
			);
		})
		.ok();
	let mut taken = 0;
	for (name, source, row) in names {
		// Only a plain name is joined to a path.
		if crate::util::path_component::AccountName::new(name).is_err() {
			tracing::warn!(
				account = %crate::log_id::account(name),
				"the account name is not one plain path component; no identifier is taken back for it"
			);
			continue;
		}
		let folder = |id: AccountId| accounts.join(BY_ID).join(id.to_string());
		// An older copy of the registry can list a holder retired since.
		if let Some(old) = registry.live(source, name).map(|entry| entry.id)
			&& is_retired(&folder(old))
		{
			registry.retire_owned(source, name, old, now);
		}
		let led = linked_id(&accounts.join(name)).and_then(|led| led.parse::<AccountId>().ok());
		if row.is_some() && led.is_some() && row != led {
			continue;
		}
		let Some(id) = row.or(led) else {
			continue;
		};
		let Some(external) = &external else {
			continue;
		};
		if external.is_tombstoned(id)
			|| external.accounts.iter().any(|entry| entry.id == id)
			|| layout::read_record(&folder(id)).as_deref() != Some(name)
			|| is_retired(&folder(id))
			|| registry.is_tombstoned(id)
			|| registry.accounts.iter().any(|entry| entry.id == id)
		{
			continue;
		}
		if source == Source::Dynamic
			&& match marker::read(data_dir, name) {
				Marker::Absent => false,
				Marker::Valid(marked) => marked != id,
				Marker::Unreadable => true,
			} {
			continue;
		}
		if let Some(held) = registry.live(source, name).map(|entry| entry.id) {
			// Identifiers sort by the time they were made.
			if id.to_string() < held.to_string() {
				continue;
			}
			registry.retire_owned(source, name, held, now);
		}
		registry.insert(id, name, source, now);
		taken += 1;
		tracing::warn!(
			account = %crate::log_id::account(name),
			"account-ids.toml did not list the identifier of the account's folder; it is taken back from the folder"
		);
	}
	taken
}

#[cfg(test)]
mod tests;
