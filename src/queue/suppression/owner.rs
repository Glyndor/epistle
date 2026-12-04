//! Whose a per-account folder is, and the lock every write to one takes.
//!
//! A folder named by the digest of an account has a lock beside it
//! (`<digest>.lock`, never removed). A write holds it from the moment the
//! folder is made until the marker is written, and so does the removal of the
//! account and the count of bounces: deciding that a folder belongs to a
//! previous owner, setting it aside and writing into the new one is then one
//! step to every other writer, in this process or another. The counts of
//! bounces under `pending/` are named by the same digest as the folder of the
//! sender and are held by the same lock.

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

use super::{SuppressionList, make_dir};
use crate::directory_store::account_folder;

impl SuppressionList {
	/// Where the folders of previous owners of a name are kept.
	pub(super) fn orphans(&self) -> PathBuf {
		self.dir.join("orphans")
	}

	/// Take the lock of the folder `dir`, making its parent when it is not
	/// there. It is held until the file is dropped; nothing called while it is
	/// held may take it again.
	pub(super) fn lock_folder(&self, dir: &Path) -> io::Result<File> {
		if let Some(parent) = dir.parent() {
			make_dir(parent)?;
		}
		account_folder::lock(dir)
	}

	/// The folder of `account`, ready for a write: locked, made, and claimed
	/// for the account (a previous owner's is set aside). The lock is held as
	/// long as the returned file is.
	pub(super) fn folder_for_write(&self, account: &str) -> io::Result<(File, PathBuf)> {
		let dir = self.account_dir(account);
		let lock = self.lock_folder(&dir)?;
		make_dir(&dir)?;
		self.claim(account)?;
		Ok((lock, dir))
	}

	/// `folder_for_write` for a write that has nobody to report to: a
	/// folder that cannot be used is logged under the account's pseudonym and
	/// the write is not made.
	pub(super) fn folder_or_warn(&self, account: &str) -> Option<(File, PathBuf)> {
		match self.folder_for_write(account) {
			Ok(folder) => Some(folder),
			Err(error) => {
				tracing::warn!(
					account = %crate::log_id::account(account),
					%error,
					"the suppression folder cannot be used; the address was not recorded"
				);
				None
			}
		}
	}

	/// Whether the folder of `account` may be read as the account's own.
	pub(super) fn readable(&self, account: &str) -> bool {
		account_folder::readable(&self.data_dir, &self.account_dir(account), account)
	}
}
