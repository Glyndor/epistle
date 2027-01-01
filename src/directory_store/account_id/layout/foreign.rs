//! A link that leads to the folder of an identifier the account does not hold.
//! A command runs with no server holding the identifiers, so what it deletes,
//! renames or writes through a link is judged against what the data directory
//! records.

use std::fs;
use std::io;
use std::path::Path;

use super::super::AccountId;
use super::super::recorded::recorded_ids;
use crate::util::path_component::{AccountName, AccountRoot, hold_identifiers, linked_id};
use crate::util::path_containment::{contained, contained_child};

/// Whether a link of `name` that leads to `id` belongs to another holder.
/// `own` is the identifier of the account when the caller knows it, else the
/// recorded one. With neither, only a folder recorded for another name is.
pub(super) fn of_another(
	recorded: &[(String, AccountId)],
	name: &str,
	own: Option<AccountId>,
	id: &str,
) -> bool {
	let own = own.or_else(|| {
		let held = recorded.iter().find(|(held, _)| held == name);
		held.map(|(_, id)| *id)
	});
	match own {
		Some(own) => own.to_string() != id,
		None => recorded
			.iter()
			.any(|(held, other)| held != name && other.to_string() == id),
	}
}

/// Whether `accounts/<name>` is a link to the folder of another holder.
pub(crate) fn link_of_another(
	data_dir: &Path,
	name: &str,
	own: Option<AccountId>,
) -> io::Result<bool> {
	let accounts = contained(data_dir, &data_dir.join("accounts"))?;
	let Some(id) = linked_id(&contained_child(&accounts, name)?) else {
		return Ok(false);
	};
	let recorded = recorded_ids(data_dir)?;
	if recorded.doubts(name, &id) {
		return Err(unsettled());
	}
	Ok(of_another(&recorded.ids, name, own, &id))
}

/// Why a link of an unsettled name is neither followed nor removed.
pub(super) fn unsettled() -> io::Error {
	io::Error::new(
		io::ErrorKind::PermissionDenied,
		"the records give the account of this link two identifiers or a retired one; start the server so that it settles the name",
	)
}

/// Remove `accounts/<name>` alone, leaving the folder it leads to as it is.
pub(crate) fn drop_link(data_dir: &Path, name: &str) -> io::Result<()> {
	let accounts = contained(data_dir, &data_dir.join("accounts"))?;
	fs::remove_file(contained_child(&accounts, name)?)
}

/// Hold this command to the recorded identifiers, as the server is held to its
/// own: from here on a link to another folder is refused.
pub(crate) fn hold_recorded(data_dir: &Path) -> io::Result<()> {
	let recorded = recorded_ids(data_dir)?;
	let ids = recorded.ids.iter();
	let ids = ids
		.map(|(name, id)| (name.clone(), id.to_string()))
		// A name an unsettled one disputes stays refused.
		.filter(|(_, id)| !recorded.claimed(id));
	hold_identifiers(data_dir, ids);
	Ok(())
}

/// The folder of `account` for a command, refused when its link leads to the
/// folder of another identifier.
pub(crate) fn command_root(data_dir: &Path, account: &AccountName) -> io::Result<AccountRoot> {
	// Asked for its refusal: it says what to do about an unsettled name.
	link_of_another(data_dir, account.as_str(), None)?;
	hold_recorded(data_dir)?;
	account.root(data_dir)
}
