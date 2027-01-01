//! What a name leaves on disk after its account is gone.
//!
//! Removing an account clears its footprint, but an account that left its
//! origin some other way (a row dropped from the SQL or LDAP directory, an
//! entry cut from `mail.toml`, a restore) leaves its data where it was. A new
//! account that takes the same name would read it. The trace of a name is the
//! places the server keys by it:
//!
//! - `accounts/<name>`: the mailbox, the Sieve scripts, the WebDAV tree, and
//!   the folders under `accounts/by-id` that were set aside from it or record
//!   it and have no link;
//! - `blobs/accounts/<name>`: the blobs uploaded into the account;
//! - `correspondents/<sha256(name)>`: who the account has written to;
//! - `suppression/accounts/<sha256(name)>`: the account's own suppression list;
//! - the app passwords and the API keys bound to the name, which would give a
//!   new owner of the name the credentials of the old one;
//! - the masked addresses owned by the name, enabled or not, which the
//!   directory delivers to the owner of the name.
//!
//! `refuse_leftover` stops an account from being created over a trace,
//! `purge` deletes one on the operator's say, and `orphans` lists the
//! mailbox directories no account owns.

pub mod known;

use std::collections::BTreeSet;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use super::account_id::layout::{detached, link_of_another, unlinked};
use super::{AppPasswordStore, MaskedAddressStore, StoreError};
use crate::api::api_keys::ApiKeyStore;
use crate::util::path_component::{
	AccountName, DigestName, NAME_RECORD, account_entry, account_folders, unlink_account,
};
use crate::util::path_containment::{contained, contained_child};

/// Every place `name` is keyed under `data_dir`, as the label shown to the
/// operator and the path. Nothing is created or read.
///
/// The two digest directories are named the way `CorrespondentStore` and
/// `SuppressionList` name them: the first digests the name with its ASCII
/// letters lowercased, the second the stored form of the name (see
/// [`crate::util::address::normalize`]), so for an external name that is not
/// plain lowercase ASCII they are two different digests. They are built here
/// without opening either store, which would create their directories. Only
/// the parent directories are resolved: the last component stays the name
/// itself, so a link there is removed and never followed.
fn locations(data_dir: &Path, name: &str) -> std::io::Result<Vec<(String, PathBuf)>> {
	let accounts = contained(data_dir, &data_dir.join("accounts"))?;
	let blobs = contained(data_dir, &data_dir.join("blobs").join("accounts"))?;
	let correspondents = contained(data_dir, &data_dir.join("correspondents"))?;
	let suppression = contained(data_dir, &data_dir.join("suppression").join("accounts"))?;
	let marker = DigestName::of(name).to_string();
	let listed = DigestName::of(&crate::util::address::normalize(name)).to_string();
	let mut places = vec![
		(
			format!("accounts/{name}"),
			// A link to the folder of an account that exists goes alone.
			match link_of_another(data_dir, name, None)? {
				true => contained_child(&accounts, name)?,
				false => account_entry(&accounts, name)?,
			},
		),
		(
			format!("blobs/accounts/{name}"),
			contained_child(&blobs, name)?,
		),
		(
			format!("correspondents/{marker}"),
			contained_child(&correspondents, &marker)?,
		),
		(
			format!("suppression/accounts/{listed}"),
			contained_child(&suppression, &listed)?,
		),
	];
	for aside in detached(data_dir, name)? {
		let label = aside.strip_prefix(&accounts).unwrap_or(&aside);
		places.push((format!("accounts/{}", label.display()), aside));
	}
	Ok(places)
}

/// Whether `path` holds data: a file or a link, or a directory with one of
/// them somewhere below it. A directory with nothing but directories in it,
/// which is what removing an account leaves of its mailbox, holds none and is
/// not a trace. A link is never followed.
pub(crate) fn holds_data(path: &Path) -> std::io::Result<bool> {
	let meta = match fs::symlink_metadata(path) {
		Ok(meta) => meta,
		Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
		Err(error) => return Err(error),
	};
	if !meta.is_dir() {
		return Ok(true);
	}
	for entry in fs::read_dir(path)? {
		let entry = entry?;
		// The marker of the identifier of the account is not its data: it
		// says which account the folder belonged to, and a name that is
		// created again gets a new identifier whether the marker is there or
		// not.
		// The same goes for the record of the name in a moved folder.
		let own = entry.file_name();
		if (own == ID_MARKER || own == NAME_RECORD) && !entry.file_type()?.is_dir() {
			continue;
		}
		if holds_data(&entry.path())? {
			return Ok(true);
		}
	}
	Ok(false)
}

/// The file inside an account folder that records the identifier of the
/// account (see `account_id::marker`).
const ID_MARKER: &str = "account.id";

/// A store error as the I/O error the callers of this module deal in. A file
/// that does not parse stops the caller: nothing is judged from half of it.
fn io_error(error: StoreError) -> std::io::Error {
	match error {
		StoreError::Io(error) => error,
		other => std::io::Error::new(ErrorKind::InvalidData, other.to_string()),
	}
}

/// How many app passwords and how many API keys are bound to `name`. Keys
/// are matched without regard to ASCII case, as their removal does.
fn credentials(data_dir: &Path, name: &str) -> std::io::Result<(usize, usize)> {
	let passwords = AppPasswordStore::open(data_dir).map_err(io_error)?;
	let keys = ApiKeyStore::open(data_dir)?
		.keys()
		.iter()
		.filter(|key| {
			key.account
				.as_deref()
				.is_some_and(|own| own.eq_ignore_ascii_case(name))
		})
		.count();
	Ok((passwords.for_account(name).len(), keys))
}

/// How many masked addresses in `masked.json` belong to `name`, enabled or
/// not: a disabled one can be switched on again. The store matches the owner
/// without regard to ASCII case. A file that does not parse is an error, not
/// an absence.
fn masked_addresses(data_dir: &Path, name: &str) -> std::io::Result<usize> {
	let store = MaskedAddressStore::open(data_dir).map_err(io_error)?;
	Ok(store.list_for_account(name).len())
}

/// The labels of the places under `data_dir` that still hold data keyed by
/// `name`, empty directories not counted, secrets never among them. `name` must already be a valid
/// account name.
pub fn found(data_dir: &Path, name: &str) -> std::io::Result<Vec<String>> {
	let mut labels = Vec::new();
	for (label, path) in locations(data_dir, name)? {
		if holds_data(&path)? {
			labels.push(label_of(data_dir, name, &label));
		}
	}
	let (passwords, keys) = credentials(data_dir, name)?;
	if passwords > 0 {
		labels.push(format!("{passwords} app password(s) in app_passwords.toml"));
	}
	if keys > 0 {
		labels.push(format!("{keys} API key(s) bound in api_keys.toml"));
	}
	let masked = masked_addresses(data_dir, name)?;
	if masked > 0 {
		labels.push(format!("{masked} masked address(es) in masked.json"));
	}
	Ok(labels)
}

/// The label of a place that holds data. The blob partition names the
/// identifier of the account whose blobs it holds when that is another
/// account than the one that holds the name now: the operator sees whose the
/// partition is. A partition that belongs to the account that holds the name
/// is named as it always was.
fn label_of(data_dir: &Path, name: &str, label: &str) -> String {
	if !label.starts_with("blobs/accounts/") {
		return label.to_string();
	}
	let current = crate::directory_store::current_id(name);
	let Some(account) = crate::storage::BlobAccount::new_with_id(name, current) else {
		return label.to_string();
	};
	let Some(recorded) = crate::api::jmap::blob_path::partition_id(data_dir, &account) else {
		return label.to_string();
	};
	if crate::directory_store::same_holder(Some(recorded), current) {
		return label.to_string();
	}
	format!("{label} (of the account {recorded})")
}

/// Delete the trace of `name` and return the labels of what was there. The
/// app passwords, the API keys and the masked addresses bound to the name go
/// first, so a new account never gets a credential or an address of the one
/// before. A link at one of the
/// places is removed, never followed. The caller has checked that no account
/// has this name and holds the store lock that keeps one from being made.
pub fn purge(data_dir: &Path, name: &str) -> std::io::Result<Vec<String>> {
	let labels = found(data_dir, name)?;
	let mut passwords = AppPasswordStore::open(data_dir).map_err(io_error)?;
	if !passwords.for_account(name).is_empty() {
		passwords.remove_account(name).map_err(io_error)?;
	}
	ApiKeyStore::open(data_dir)?.revoke_bound_to(name)?;
	if masked_addresses(data_dir, name)? > 0 {
		MaskedAddressStore::open(data_dir)
			.map_err(io_error)?
			.remove_all_for_account(name)
			.map_err(io_error)?;
	}
	for (_, path) in locations(data_dir, name)? {
		let meta = match fs::symlink_metadata(&path) {
			Ok(meta) => meta,
			Err(error) if error.kind() == ErrorKind::NotFound => continue,
			Err(error) => return Err(error),
		};
		if meta.is_dir() {
			fs::remove_dir_all(&path)?;
		} else {
			fs::remove_file(&path)?;
		}
	}
	unlink_account(data_dir, name)?;
	Ok(labels)
}

/// The error a new account gets when its name still has a trace on disk.
/// Called with the path of `accounts.toml` (the data directory is its parent)
/// and a name that no account of any origin holds, so whatever sits on disk
/// under it belongs to an account that is gone.
pub(crate) fn refuse_leftover(accounts_file: &Path, name: &str) -> Result<(), StoreError> {
	let Some(data_dir) = accounts_file.parent() else {
		return Ok(());
	};
	let labels = found(data_dir, name)?;
	if labels.is_empty() {
		return Ok(());
	}
	Err(StoreError::Invalid(format!(
		"the name {name} still has data on disk from an account that no longer exists ({}); \
		 choose another name, or delete that data with `epistle account purge-trace {name}`",
		labels.join(", ")
	)))
}

/// The directories of `accounts/` that `is_known` does not name and that hold
/// data, sorted. A file, an empty directory, or a name that cannot be an
/// account name, is not a mailbox and is left out.
pub fn orphans(data_dir: &Path, is_known: impl Fn(&str) -> bool) -> std::io::Result<Vec<String>> {
	let accounts = contained(data_dir, &data_dir.join("accounts"))?;
	let entries = match account_folders(data_dir, &accounts) {
		Ok(entries) => entries,
		Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
		Err(error) => return Err(error),
	};
	let mut names = BTreeSet::new();
	for (name, folder) in entries.into_iter().chain(unlinked(data_dir)?) {
		if AccountName::new(&name).is_err() {
			continue;
		}
		if !holds_data(&folder)? {
			continue;
		}
		if !is_known(&name) {
			names.insert(name);
		}
	}
	Ok(names.into_iter().collect())
}

#[cfg(test)]
mod tests;
