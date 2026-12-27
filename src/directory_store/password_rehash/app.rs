//! The rewrite of an app password's hash at the argon2id cost in force.
//!
//! The same rule as for the account password (see [`super`]): after a
//! sign-in with the app password, a hash weaker than the cost in force is
//! replaced by one of the same secret, written to `app_passwords.toml` under
//! its lock and only while the credential still holds the hash that
//! verified. A failed write leaves the old hash and the sign-in untouched.

use crate::directory_store::app_passwords::AppPasswordStore;
use crate::directory_store::{AccountStore, StoreError};

/// The event a failed rewrite is logged under.
const EVENT: &str = "app_password.rehash.failed";

impl AccountStore {
	/// Rewrite the hash of `account`'s app password `label` from `password`,
	/// which verified against `verified_hash`. Does nothing when the
	/// credential no longer holds that hash, so the work of hashing is not
	/// spent on a secret that was rotated or removed in the meantime.
	pub(in crate::directory_store) fn rehash_app_password(
		&self,
		account: &str,
		label: &str,
		verified_hash: &str,
		password: &str,
	) {
		let owner = account.to_ascii_lowercase();
		let held = self
			.app_passwords
			.read()
			.expect("app-passwords lock")
			.iter()
			.any(|(name, app)| *name == owner && app.label == label && app.hash == verified_hash);
		if !held {
			return;
		}
		// Hash outside the locks: the memory-hard function must not stall
		// every other reader of the store.
		let fresh = match crate::smtp::auth::upgraded_hash(verified_hash, password) {
			Some(Ok(fresh)) => fresh,
			Some(Err(error)) => return super::failed(EVENT, account, &error),
			None => return,
		};
		let Some(data_dir) = self.path.parent() else {
			return super::failed(EVENT, account, "account store path has no parent directory");
		};
		let mut disk = match AppPasswordStore::open(data_dir) {
			Ok(disk) => disk,
			Err(error) => return super::failed(EVENT, account, &error.to_string()),
		};
		// The class follows the credential to its new hash: bound to the new
		// one before the write, the old binding dropped after it. A credential
		// without a class leaves the bindings file alone.
		let from = crate::evidence::bindings::app_password_key(verified_hash);
		let to = crate::evidence::bindings::app_password_key(&fresh);
		let classed = match crate::evidence::bindings::load(data_dir) {
			Ok(bindings) => bindings.credentials.contains_key(&from),
			Err(error) => return super::failed(EVENT, account, &error.to_string()),
		};
		if classed
			&& let Err(error) = crate::evidence::bindings::update(data_dir, |bindings| {
				if let Some(class) = bindings.credentials.get(&from).copied() {
					bindings.credentials.insert(to.clone(), class);
				}
			}) {
			return super::failed(EVENT, account, &error.to_string());
		}
		// The binding carried to the new hash is dropped when nothing was
		// written, whether the secret was rotated first or the write failed.
		let drop_new_binding = || {
			if classed
				&& let Err(error) = crate::evidence::bindings::update(data_dir, |bindings| {
					bindings.credentials.remove(&to);
				}) {
				super::failed(EVENT, account, &error.to_string());
			}
		};
		let written = disk.rehash_and_commit(&owner, label, verified_hash, fresh, |entries| {
			self.replace_app_passwords(entries);
		});
		match written {
			Ok(()) => {
				if classed
					&& let Err(error) = crate::evidence::bindings::update(data_dir, |bindings| {
						bindings.credentials.remove(&from);
					}) {
					super::failed(EVENT, account, &error.to_string());
				}
				self.rebuild_directory();
				tracing::info!(
					target: "epistle::auth",
					event = "app_password.rehash",
					account = %crate::log_id::account(account),
					"rewrote an app password hash at the configured argon2id cost"
				);
			}
			Err(StoreError::Invalid(_) | StoreError::NotFound(_)) => drop_new_binding(),
			Err(error) => {
				drop_new_binding();
				super::failed(EVENT, account, &error.to_string());
			}
		}
	}
}
