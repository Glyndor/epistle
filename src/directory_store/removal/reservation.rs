//! The reservation a removal holds on the account it is removing.
//!
//! A removal destroys what an account holds in several steps, some of which
//! wait. It first reserves the account in `accounts.toml`, under the same lock
//! every write takes, after asking whether its caller may remove it. From then
//! on no other write changes which addresses and domains the account holds, or
//! removes it, so it cannot move to another tenant, or be removed and created
//! again, under the removal. Every other change is still taken, so a removal
//! that cannot finish leaves an account that can be suspended or reset.
//!
//! One removal of an account runs at a time, whichever process on the data
//! directory runs it. The reservation says which removal holds the account and
//! stays when its process dies; a lock on a file of the account says that the
//! removal is still running, and the kernel lets it go when the process ends.
//! Only a removal holding that lock takes a reservation over.

use std::path::Path;

use super::super::{AccountId, AccountStore, DynamicAccount, DynamicFile, StoreError};
use crate::storage::lock::FileLock;
use crate::util::path_component::DigestName;
use crate::util::path_containment::contained;

/// The directory beside the account file that holds the removal locks.
const LOCKS: &str = "removals";

/// What a reservation gives the removal that made it.
pub(super) struct Reserved {
	/// Names this removal in the file.
	pub(super) token: String,
	/// The addresses the account held when it was reserved.
	pub(super) addresses: Vec<String>,
	/// The identifier the account held when it was reserved, which tells its
	/// queue from that of an earlier or later account of the same name.
	pub(super) id: Option<AccountId>,
}

/// The accounts a write must leave where they are, each with its token, its
/// addresses and its catch-all domains.
pub(in crate::directory_store) struct Held(Vec<(String, String, DynamicAccount)>);

/// The reserved accounts of `state`, but for `removing`. A reservation whose
/// account is not in the file is dropped, so that a later account of that name
/// starts free.
pub(in crate::directory_store) fn held(state: &mut DynamicFile, removing: Option<&str>) -> Held {
	let accounts = &state.accounts;
	state
		.removals
		.retain(|name, _| accounts.iter().any(|account| &account.name == name));
	let held = state
		.removals
		.iter()
		.filter(|(name, _)| removing != Some(name.as_str()))
		.filter_map(|(name, token)| {
			let account = accounts.iter().find(|account| &account.name == name)?;
			Some((name.clone(), token.clone(), account.clone()))
		})
		.collect();
	Held(held)
}

/// Refuse a write that removed an account in `held`, changed its addresses or
/// its catch-all domains, or changed its reservation.
pub(in crate::directory_store) fn untouched(
	state: &DynamicFile,
	held: &Held,
) -> Result<(), StoreError> {
	for (name, token, before) in &held.0 {
		let in_place = state
			.accounts
			.iter()
			.find(|account| &account.name == name)
			.is_some_and(|account| {
				account.addresses == before.addresses && account.catch_all == before.catch_all
			});
		if !in_place || state.removals.get(name) != Some(token) {
			return Err(StoreError::BeingRemoved(name.clone()));
		}
	}
	Ok(())
}

impl AccountStore {
	/// Mark the removal of `name` as running until the returned lock is
	/// dropped, also when its caller gives up on it half way, refusing a
	/// second one while the first has not ended. It never waits.
	pub(super) fn running_removal(&self, name: &str) -> Result<FileLock, StoreError> {
		let data_dir = self.store_path().parent().unwrap_or(Path::new("."));
		let dir = contained(data_dir, &data_dir.join(LOCKS))?;
		std::fs::create_dir_all(&dir)?;
		// The file is kept after the removal: replacing a lock file while
		// another caller holds it would split the critical section.
		let path = DigestName::of(name).lock_in_dir(&dir)?;
		FileLock::try_acquire(&path)?.ok_or_else(|| StoreError::BeingRemoved(name.to_string()))
	}

	/// Ask `authorize` about the account `name` as it is under the lock, and
	/// reserve it for a removal. A reservation left by a removal that did not
	/// finish is taken over.
	pub(super) fn reserve_removal(
		&self,
		name: &str,
		data_dir: &Path,
		authorize: impl FnOnce(&DynamicAccount) -> bool,
	) -> Result<Reserved, StoreError> {
		let token = uuid::Uuid::now_v7().to_string();
		let mut addresses = Vec::new();
		let mut id = None;
		self.mutate_store_except(Some(name), |state| {
			let account = state
				.accounts
				.iter()
				.find(|account| account.name == name)
				.ok_or_else(|| StoreError::NotFound(name.to_string()))?;
			// Asked first, so a caller that may not remove the account learns
			// nothing about the stores it would have to read.
			if !authorize(account) {
				return Err(StoreError::NotFound(name.to_string()));
			}
			// Read under the same lock as the reservation and before it is made:
			// a store that cannot be understood stops the removal before anything
			// of the account changes, the account included. Reading writes nothing,
			// so a failure leaves the file as it was.
			super::check_stores(data_dir)?;
			// Found out before anything is destroyed: the removal retires the
			// account's identifier at its end and cannot do it with a
			// registry that cannot be read.
			self.check_account_id_registry()?;
			addresses.clone_from(&account.addresses);
			id = account.id;
			state.removals.insert(name.to_string(), token.clone());
			Ok(())
		})?;
		Ok(Reserved {
			token,
			addresses,
			id,
		})
	}

	/// Reserve the removal of `name` and leave it reserved, as a removal that
	/// has not ended does. Only for the tests of the upload path, which need
	/// the account to be going while a write of it waits.
	#[cfg(test)]
	pub(crate) fn reserve_removal_for_tests(
		&self,
		name: &str,
		data_dir: &Path,
	) -> Result<(), StoreError> {
		self.reserve_removal(name, data_dir, |_| true).map(|_| ())
	}

	/// Remove the account the removal named `token` holds, and its
	/// reservation, in one write.
	pub(super) fn remove_reserved(&self, name: &str, token: &str) -> Result<(), StoreError> {
		self.mutate_store_except(Some(name), |state| {
			if state.removals.get(name).map(String::as_str) != Some(token) {
				return Err(StoreError::BeingRemoved(name.to_string()));
			}
			let held = state
				.accounts
				.iter()
				.find(|account| account.name == name)
				.and_then(|account| account.id);
			let before = state.accounts.len();
			state.accounts.retain(|account| account.name != name);
			if state.accounts.len() == before {
				return Err(StoreError::NotFound(name.to_string()));
			}
			// The identifier is retired in the same critical section, so a
			// name taken again after this removal starts with a new one.
			self.retire_account_id(name, held)?;
			state.removals.remove(name);
			Ok(())
		})
	}
}
