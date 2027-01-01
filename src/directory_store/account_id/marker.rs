//! The marker file `accounts/<name>/account.id`.
//!
//! It holds the account's identifier and a newline, and lives inside the
//! account's own directory. An older release that rewrites `accounts.toml`
//! does not touch it, so it is the copy that survives such a rewrite; the
//! directory goes away with the account, so a marker never outlives the
//! account it names unless a directory is put back from a copy.
//!
//! The marker corroborates the identifier; it is not required. It is written
//! only into a directory that is already there, because the directory of a
//! mailbox is made by the first delivery and not by this module, and the
//! account does not depend on it: a marker that cannot be written is logged,
//! and the next start tries again.

use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use super::AccountId;
use crate::util::path_component::{AccountName, linked_id};

/// The file name inside the account directory.
pub(in crate::directory_store) const FILE: &str = "account.id";

/// The longest marker read: an identifier, a newline, and room to spare.
const MAX_LEN: u64 = 128;

/// What the account directory holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Marker {
	/// No marker, or none this process may read.
	Absent,
	/// A marker with an identifier.
	Valid(AccountId),
	/// Something is there, but it is not an identifier, is not a plain file,
	/// or cannot be reached without following a link.
	Unreadable,
}

impl Marker {
	/// The identifier, when the marker holds one.
	pub(super) fn id(self) -> Option<AccountId> {
		match self {
			Self::Valid(id) => Some(id),
			Self::Absent | Self::Unreadable => None,
		}
	}
}

/// The marker file of the account `name`, inside its directory.
pub(super) fn path(data_dir: &Path, name: &str) -> std::io::Result<PathBuf> {
	AccountName::new(name)?.root(data_dir)?.file(FILE)
}

/// Whether the account `name` has a directory of its own: a real one, not a
/// link and not a file.
pub(super) fn has_directory(data_dir: &Path, name: &str) -> bool {
	let Ok(account) = AccountName::new(name) else {
		return false;
	};
	let Ok(root) = account.root(data_dir) else {
		return false;
	};
	std::fs::symlink_metadata(root.as_path()).is_ok_and(|meta| meta.is_dir())
}

/// Read the marker of the account `name`. It never follows a link and never
/// blocks on a file that is not a regular one.
pub(super) fn read(data_dir: &Path, name: &str) -> Marker {
	match path(data_dir, name) {
		Ok(path) => read_file(&path),
		Err(_) => Marker::Unreadable,
	}
}

/// Read the marker file at `path`, with the same care as [`read`]: it never
/// follows a link and never blocks on a file that is not a regular one.
pub(super) fn read_file(path: &Path) -> Marker {
	// A marker this process may not open says nothing about the account: it is
	// treated as absent, not as a disagreement.
	read_with(path, Marker::Absent)
}

/// Read the tag of a satellite folder. It differs from `read_file` in one
/// case: a tag this process may not open is `Unreadable`, not absent, because
/// the tag decides whose the folder is and a folder must not be given to the
/// current account over a tag nobody could read.
pub(super) fn read_tag(path: &Path) -> Marker {
	read_with(path, Marker::Unreadable)
}

fn read_with(path: &Path, denied: Marker) -> Marker {
	let opened = OpenOptions::new()
		.read(true)
		.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
		.open(path);
	let file = match opened {
		Ok(file) => file,
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Marker::Absent,
		Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => return denied,
		Err(_) => return Marker::Unreadable,
	};
	if !file.metadata().is_ok_and(|meta| meta.is_file()) {
		return Marker::Unreadable;
	}
	let mut text = String::new();
	if file.take(MAX_LEN).read_to_string(&mut text).is_err() {
		return Marker::Unreadable;
	}
	text.trim()
		.parse()
		.map_or(Marker::Unreadable, Marker::Valid)
}

/// Write `id` as the marker of the account `name`, when the account has a
/// directory; answers whether it did. The write goes through a staging file
/// and a rename, at `0600`, and the parent directory is synced, so a reader
/// sees the old marker or the new one and a crash leaves the old one in
/// place. The rename replaces what is at `account.id` (a leftover of an
/// earlier account of that name, a link, a special file) and never writes
/// through it. A directory that is a link is refused.
pub(super) fn install(data_dir: &Path, name: &str, id: AccountId) -> std::io::Result<bool> {
	// A link to the folder of another identifier is not written through: the
	// marker there is what tells whose folder it is.
	let link = data_dir.join("accounts").join(name);
	if !has_directory(data_dir, name)
		|| linked_id(&link).is_some_and(|led| led.parse().ok() != Some(id))
	{
		return Ok(false);
	}
	let path = path(data_dir, name)?;
	crate::storage::write_secret(&path, format!("{id}\n").as_bytes())?;
	Ok(true)
}

/// Write each marker of `pending` (an account name and its identifier), as a
/// best effort: a marker that cannot be written is logged under the account's
/// log pseudonym, and the next start tries again. Answers how many were
/// written.
pub(super) fn install_all(data_dir: &Path, pending: &[(String, AccountId)]) -> usize {
	let mut written = 0;
	for (name, id) in pending {
		match install(data_dir, name, *id) {
			Ok(true) => written += 1,
			Ok(false) => {}
			Err(error) => tracing::warn!(
				account = %crate::log_id::account(name),
				%error,
				"cannot write the account identifier marker; the identifier is kept in the registry and in accounts.toml"
			),
		}
	}
	written
}
