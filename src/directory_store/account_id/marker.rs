//! The marker file `accounts/<name>/account.id`.
//!
//! It holds the account's identifier and a newline, and lives inside the
//! account's own directory. An older release that rewrites `accounts.toml`
//! does not touch it, so it is the copy that survives such a rewrite; the
//! directory goes away with the account, so a marker never outlives the
//! account it names unless a directory is put back from a copy.

use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use super::AccountId;
use crate::util::path_component::AccountName;

/// The file name inside the account directory.
const FILE: &str = "account.id";

/// The longest marker read: an identifier, a newline, and room to spare.
const MAX_LEN: u64 = 128;

/// What the account directory holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Marker {
	/// No marker.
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

fn path(data_dir: &Path, name: &str) -> std::io::Result<PathBuf> {
	AccountName::new(name)?.root(data_dir)?.file(FILE)
}

/// Read the marker of the account `name`. It never follows a link and never
/// blocks on a file that is not a regular one.
pub(super) fn read(data_dir: &Path, name: &str) -> Marker {
	let Ok(path) = path(data_dir, name) else {
		return Marker::Unreadable;
	};
	let opened = OpenOptions::new()
		.read(true)
		.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
		.open(&path);
	let file = match opened {
		Ok(file) => file,
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Marker::Absent,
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

/// Write `id` as the marker of the account `name`, creating the account's
/// directory (`0700`) when it is not there. The file is created with
/// `create_new`, `0600`, and without following a link. A marker that is
/// already there is a leftover of an earlier account of that name: it is
/// unlinked and the new one is created.
pub(super) fn install(data_dir: &Path, name: &str, id: AccountId) -> std::io::Result<()> {
	let account = AccountName::new(name)?;
	let dir = data_dir.join("accounts").join(account.as_str());
	if matches!(std::fs::symlink_metadata(&dir), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
	{
		crate::storage::create_private_dir(data_dir, &dir)?;
	}
	let path = path(data_dir, name)?;
	match create(&path, id) {
		Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
			std::fs::remove_file(&path)?;
			create(&path, id)
		}
		other => other,
	}
}

fn create(path: &Path, id: AccountId) -> std::io::Result<()> {
	let mut file = OpenOptions::new()
		.write(true)
		.create_new(true)
		.mode(0o600)
		.custom_flags(libc::O_NOFOLLOW)
		.open(path)?;
	file.write_all(format!("{id}\n").as_bytes())?;
	file.sync_all()
}
