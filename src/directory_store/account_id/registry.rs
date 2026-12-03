//! `<data_dir>/account-ids.toml`: the identifier each account holds, and the
//! tombstones of the ones that were retired. The accounts of the SQL and LDAP
//! directories have a sibling file of the same shape,
//! `<data_dir>/account-ids-external.toml`, so that a release that does not know
//! them never meets a source it cannot read.
//!
//! Writers hold the lock of `accounts.toml`, so the registry needs no lock
//! of its own and the order of locks does not change. SQL writers read an
//! atomic snapshot without that lock. Each write uses a staging file and a
//! rename, so a reader sees the old file or the new one. A staging file left
//! by a crash is never read.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use super::AccountId;

/// The file name under the data directory.
const FILE: &str = "account-ids.toml";

/// The sibling file of the accounts that an external directory lists.
pub(super) const EXTERNAL_FILE: &str = "account-ids-external.toml";

/// Where an account is declared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Source {
	/// Made through the API or the CLI and kept in `accounts.toml`.
	Dynamic,
	/// Declared in `mail.toml`.
	Static,
	/// Listed by the SQL directory.
	Sql,
	/// Listed by the LDAP directory.
	Ldap,
}

/// An account that holds an identifier now.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Entry {
	pub(super) id: AccountId,
	pub(super) name: String,
	pub(super) source: Source,
	pub(super) created_at: String,
}

/// An identifier that was retired and is never given again.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Tombstone {
	pub(super) id: AccountId,
	pub(super) name: String,
	pub(super) deleted_at: String,
}

/// The parsed registry.
#[derive(Debug, Default, Serialize, Deserialize)]
pub(super) struct Registry {
	#[serde(default, rename = "account", skip_serializing_if = "Vec::is_empty")]
	pub(super) accounts: Vec<Entry>,
	#[serde(default, rename = "tombstone", skip_serializing_if = "Vec::is_empty")]
	pub(super) tombstones: Vec<Tombstone>,
}

/// The registry's path under `data_dir`.
pub(super) fn path(data_dir: &Path) -> PathBuf {
	data_dir.join(FILE)
}

/// The path of the registry of the external directories under `data_dir`.
pub(super) fn external_path(data_dir: &Path) -> PathBuf {
	data_dir.join(EXTERNAL_FILE)
}

/// The current time as the registry writes it: RFC 3339, UTC.
pub(super) fn now() -> String {
	let secs = SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.map_or(0, |elapsed| elapsed.as_secs());
	crate::clock::rfc3339(secs)
}

impl Registry {
	/// Read the registry at `path`. A file that is not there is an empty
	/// registry; one that cannot be understood is an error, because
	/// treating it as empty would hand out identifiers that were retired.
	///
	/// The parser's message is not carried: it quotes the offending line, and
	/// this file holds account names, which must not reach a log.
	pub(super) fn load(path: &Path) -> std::io::Result<Self> {
		match std::fs::read_to_string(path) {
			Ok(text) => toml::from_str(&text).map_err(|_| {
				let file = path.file_name().and_then(|name| name.to_str());
				std::io::Error::new(
					std::io::ErrorKind::InvalidData,
					format!(
						"{} cannot be parsed; repair or remove it",
						file.unwrap_or(FILE)
					),
				)
			}),
			Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
			Err(error) => Err(error),
		}
	}

	/// Write the registry to `path` atomically, readable by its owner alone.
	pub(super) fn save(&self, path: &Path) -> std::io::Result<()> {
		let text = toml::to_string_pretty(self).map_err(|error| {
			std::io::Error::new(std::io::ErrorKind::InvalidData, error.to_string())
		})?;
		crate::storage::write_secret(path, text.as_bytes())
	}

	/// Whether `id` was retired.
	pub(super) fn is_tombstoned(&self, id: AccountId) -> bool {
		self.tombstones.iter().any(|stone| stone.id == id)
	}

	/// The entry of the account `name` from `source`, unless its identifier
	/// was retired: a retired identifier is never valid, whatever else says
	/// it is.
	pub(super) fn live(&self, source: Source, name: &str) -> Option<&Entry> {
		self.accounts.iter().find(|entry| {
			entry.source == source && entry.name == name && !self.is_tombstoned(entry.id)
		})
	}

	/// Record that the account `name` from `source` holds `id`.
	pub(super) fn insert(&mut self, id: AccountId, name: &str, source: Source, now: &str) {
		self.accounts.push(Entry {
			id,
			name: name.to_string(),
			source,
			created_at: now.to_string(),
		});
	}

	/// Retire `id`: drop its entry and keep a tombstone, once.
	pub(super) fn retire(&mut self, id: AccountId, name: &str, now: &str) {
		self.accounts.retain(|entry| entry.id != id);
		if !self.is_tombstoned(id) {
			self.tombstones.push(Tombstone {
				id,
				name: name.to_string(),
				deleted_at: now.to_string(),
			});
		}
	}

	/// Retire `id`, seen in a copy that belongs to the account `name` from
	/// `source`, unless the registry lists it for another account: a copy
	/// that holds somebody else's identifier must not retire it.
	pub(super) fn retire_owned(&mut self, source: Source, name: &str, id: AccountId, now: &str) {
		let elsewhere = self
			.accounts
			.iter()
			.any(|entry| entry.id == id && (entry.source != source || entry.name != name));
		if !elsewhere {
			self.retire(id, name, now);
		}
	}

	/// Retire every identifier the account `name` from `source` holds, and
	/// say which they were.
	pub(super) fn retire_name(&mut self, source: Source, name: &str, now: &str) -> Vec<AccountId> {
		let held: Vec<AccountId> = self
			.accounts
			.iter()
			.filter(|entry| entry.source == source && entry.name == name)
			.map(|entry| entry.id)
			.collect();
		for id in &held {
			self.retire(*id, name, now);
		}
		held
	}

	/// Drop the second entry of an identifier that is listed twice.
	pub(super) fn dedupe(&mut self) {
		let mut seen = HashSet::new();
		self.accounts.retain(|entry| seen.insert(entry.id));
	}

	/// Retire every entry whose identifier is not in `keep`, and say how
	/// many there were: the account it named is gone or holds another
	/// identifier now.
	pub(super) fn retire_unlisted(&mut self, keep: &HashSet<AccountId>, now: &str) -> usize {
		let gone: Vec<(AccountId, String)> = self
			.accounts
			.iter()
			.filter(|entry| !keep.contains(&entry.id))
			.map(|entry| (entry.id, entry.name.clone()))
			.collect();
		for (id, name) in &gone {
			self.retire(*id, name, now);
		}
		gone.len()
	}
}
