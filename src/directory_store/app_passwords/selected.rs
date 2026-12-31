//! Changes to one app password, named by its label or bound to the entry the
//! caller read: a password revoked, replaced or made again under the same
//! label meanwhile is then left as it is.

use super::{AppPassword, AppPasswordFile, AppPasswordStore, find_mut};
use crate::config::Protocol;
use crate::directory_store::StoreError;

impl AppPasswordStore {
	/// Replace the hash of an account's app password, keeping its label,
	/// expiry, range and `save_sent`. The old secret stops working in the
	/// same write. `NotFound` if absent.
	pub fn rotate(&mut self, account: &str, label: &str, hash: String) -> Result<(), StoreError> {
		self.replace_hash(account, label, None, hash)
	}

	/// [`Self::rotate`] of the app password `seen`; `Invalid` when the label
	/// no longer holds it.
	pub(crate) fn rotate_read(
		&mut self,
		account: &str,
		seen: &AppPassword,
		hash: String,
	) -> Result<(), StoreError> {
		self.replace_hash(account, &seen.label, Some(seen), hash)
	}

	/// Limit an app password to `protocols`, or lift the limit with `None`.
	/// `NotFound` if absent; an empty list is `Invalid`.
	pub fn set_protocols(
		&mut self,
		account: &str,
		label: &str,
		protocols: Option<Vec<Protocol>>,
	) -> Result<(), StoreError> {
		self.limit_protocols(account, label, None, protocols)
	}

	/// [`Self::set_protocols`] of the app password `seen`; `Invalid` when the
	/// label no longer holds it.
	pub(crate) fn set_protocols_read(
		&mut self,
		account: &str,
		seen: &AppPassword,
		protocols: Option<Vec<Protocol>>,
	) -> Result<(), StoreError> {
		self.limit_protocols(account, &seen.label, Some(seen), protocols)
	}

	/// Give an app password a new label, keeping its secret and settings.
	/// `NotFound` if `label` is absent, `Duplicate` if `new_label` is taken.
	pub fn rename(
		&mut self,
		account: &str,
		label: &str,
		new_label: &str,
	) -> Result<(), StoreError> {
		self.relabel(account, label, None, new_label)
	}

	/// [`Self::rename`] of the app password `seen`; `Invalid` when its label
	/// no longer holds it.
	pub(crate) fn rename_read(
		&mut self,
		account: &str,
		seen: &AppPassword,
		new_label: &str,
	) -> Result<(), StoreError> {
		self.relabel(account, &seen.label, Some(seen), new_label)
	}

	/// Remove the app password `seen`; `Invalid` when its label no longer
	/// holds it, `NotFound` when nothing does.
	pub(crate) fn remove_read(
		&mut self,
		account: &str,
		seen: &AppPassword,
	) -> Result<(), StoreError> {
		self.remove_read_and_commit(account, seen, |_| {})
	}

	/// [`Self::remove_read`] that hands the post-write entries to `commit`
	/// under the file's lock.
	pub(crate) fn remove_read_and_commit(
		&mut self,
		account: &str,
		seen: &AppPassword,
		commit: impl FnOnce(&[(String, AppPassword)]),
	) -> Result<(), StoreError> {
		let account = account.to_ascii_lowercase();
		let change = |state: &mut AppPasswordFile| -> Result<(), StoreError> {
			chosen(state, &account, &seen.label, Some(seen))?;
			if let Some(entry) = state.accounts.get_mut(&account) {
				entry.passwords.retain(|app| app.label != seen.label);
			}
			Ok(())
		};
		self.edit_committed(change, commit)
	}

	fn replace_hash(
		&mut self,
		account: &str,
		label: &str,
		seen: Option<&AppPassword>,
		hash: String,
	) -> Result<(), StoreError> {
		let account = account.to_ascii_lowercase();
		self.update(|state| {
			let app = chosen(state, &account, label, seen)?;
			app.rotated_from = app.current_number();
			app.hash = hash;
			app.number = 0;
			Ok(())
		})
	}

	fn limit_protocols(
		&mut self,
		account: &str,
		label: &str,
		seen: Option<&AppPassword>,
		protocols: Option<Vec<Protocol>>,
	) -> Result<(), StoreError> {
		if protocols.as_ref().is_some_and(Vec::is_empty) {
			return Err(StoreError::Invalid(
				"the protocol list is empty".to_string(),
			));
		}
		let account = account.to_ascii_lowercase();
		self.update(|state| {
			chosen(state, &account, label, seen)?.protocols = protocols;
			Ok(())
		})
	}

	fn relabel(
		&mut self,
		account: &str,
		label: &str,
		seen: Option<&AppPassword>,
		new_label: &str,
	) -> Result<(), StoreError> {
		let account = account.to_ascii_lowercase();
		let change =
			|state: &mut AppPasswordFile| -> Result<(), StoreError> {
				chosen(state, &account, label, seen)?;
				if label != new_label
					&& state.accounts.get(&account).is_some_and(|entry| {
						entry.passwords.iter().any(|app| app.label == new_label)
					}) {
					return Err(StoreError::Duplicate(new_label.to_string()));
				}
				find_mut(state, &account, label)?.label = new_label.to_string();
				Ok(())
			};
		self.edit_committed(change, |_| {})
	}
}

/// The app password `label` of `account`, refused when `seen` was read and
/// the one stored now belongs to another holder or has another hash.
fn chosen<'a>(
	state: &'a mut AppPasswordFile,
	account: &str,
	label: &str,
	seen: Option<&AppPassword>,
) -> Result<&'a mut AppPassword, StoreError> {
	let app = find_mut(state, account, label)?;
	if seen.is_some_and(|seen| app.account_id != seen.account_id || app.hash != seen.hash) {
		return Err(StoreError::Invalid(format!(
			"the app password \"{label}\" changed meanwhile; nothing was done, run it again"
		)));
	}
	Ok(app)
}
