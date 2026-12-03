//! `<data_dir>/tenant-ids.toml`: the identifier each tenant holds, and the
//! tombstones of the ones that were retired.
//!
//! The file is read and written while the lock `.tenant-ids.lock` is held
//! (see [`super::TenantIds::assign`]). Each write goes through a staging file
//! and a rename, so a reader sees the old file or the new one, and a staging
//! file left by a crash is never read.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use super::TenantId;

/// The file name under the data directory.
const FILE: &str = "tenant-ids.toml";

/// A tenant that holds an identifier now.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Entry {
	pub(super) id: TenantId,
	pub(super) name: String,
	pub(super) created_at: String,
}

/// An identifier that was retired and is never given again.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Tombstone {
	pub(super) id: TenantId,
	pub(super) name: String,
	pub(super) deleted_at: String,
}

/// The parsed registry.
#[derive(Debug, Default, Serialize, Deserialize)]
pub(super) struct Registry {
	#[serde(default, rename = "tenant", skip_serializing_if = "Vec::is_empty")]
	pub(super) tenants: Vec<Entry>,
	#[serde(default, rename = "tombstone", skip_serializing_if = "Vec::is_empty")]
	pub(super) tombstones: Vec<Tombstone>,
}

/// The registry's path under `data_dir`.
pub(super) fn path(data_dir: &Path) -> PathBuf {
	data_dir.join(FILE)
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
	/// registry; one that cannot be understood is an error, because treating
	/// it as empty would hand out new identifiers to tenants that have one.
	///
	/// The parser's message is not carried: it quotes the offending line, and
	/// this file holds tenant names, which must not reach a log.
	pub(super) fn load(path: &Path) -> std::io::Result<Self> {
		match std::fs::read_to_string(path) {
			Ok(text) => toml::from_str(&text).map_err(|_| {
				std::io::Error::new(
					std::io::ErrorKind::InvalidData,
					format!("{FILE} cannot be parsed; repair or remove it"),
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
	pub(super) fn is_tombstoned(&self, id: TenantId) -> bool {
		self.tombstones.iter().any(|stone| stone.id == id)
	}

	/// The entry of the tenant called exactly `name`, unless its identifier
	/// was retired: a retired identifier is never valid.
	pub(super) fn live(&self, name: &str) -> Option<&Entry> {
		self.tenants
			.iter()
			.find(|entry| entry.name == name && !self.is_tombstoned(entry.id))
	}

	/// The entry of the tenant called `name`, spelled as in the registry or,
	/// failing that, differing from it only in the case of ASCII letters.
	pub(super) fn find_loose(&self, name: &str) -> Option<&Entry> {
		self.live(name).or_else(|| {
			self.tenants.iter().find(|entry| {
				entry.name.eq_ignore_ascii_case(name) && !self.is_tombstoned(entry.id)
			})
		})
	}

	/// An identifier no tenant, live or retired, holds.
	fn fresh_id(&self) -> TenantId {
		loop {
			let id = TenantId::new();
			if !self.is_tombstoned(id) && !self.tenants.iter().any(|entry| entry.id == id) {
				return id;
			}
		}
	}

	/// Retire `id`: drop its entry and keep a tombstone, once.
	fn retire(&mut self, id: TenantId, name: &str, now: &str) {
		self.tenants.retain(|entry| entry.id != id);
		if !self.is_tombstoned(id) {
			self.tombstones.push(Tombstone {
				id,
				name: name.to_string(),
				deleted_at: now.to_string(),
			});
		}
	}

	/// Make the registry say what `named` (the names in `mail.toml`) says:
	/// retire every entry whose name is not there (or that repeats an earlier
	/// entry's name, or whose identifier was retired), and give a new
	/// identifier to every name that has none. Returns how many were created
	/// and how many retired.
	pub(super) fn reconcile(&mut self, named: &[&str], now: &str) -> (usize, usize) {
		let mut seen: HashSet<&str> = HashSet::new();
		let gone: Vec<(TenantId, String)> = self
			.tenants
			.iter()
			.filter(|entry| {
				self.is_tombstoned(entry.id)
					|| !named.contains(&entry.name.as_str())
					|| !seen.insert(entry.name.as_str())
			})
			.map(|entry| (entry.id, entry.name.clone()))
			.collect();
		for (id, name) in &gone {
			self.retire(*id, name, now);
		}
		let mut created = 0;
		for name in named {
			if self.live(name).is_none() {
				let id = self.fresh_id();
				self.tenants.push(Entry {
					id,
					name: (*name).to_string(),
					created_at: now.to_string(),
				});
				created += 1;
			}
		}
		(created, gone.len())
	}
}
