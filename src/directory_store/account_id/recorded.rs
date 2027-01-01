//! The identifier of each account name as the data directory records it, for a
//! command that runs without an account store.

use std::collections::{HashMap, HashSet};
use std::io;
use std::path::Path;

use super::AccountId;
use super::registry::{self, Registry, Source};

/// What the registries and `accounts.toml` say about the account names.
pub(super) struct Recorded {
	/// Every name with the one identifier they give it.
	pub(super) ids: Vec<(String, AccountId)>,
	/// The names they give two identifiers, or only retired ones, with those
	/// identifiers. Whose folders these are is for the server to settle.
	pub(super) unsettled: HashMap<String, HashSet<AccountId>>,
}

impl Recorded {
	/// Whether the link of `name` to the folder `id` cannot be judged: the
	/// name is unsettled, or an unsettled name claims the folder.
	pub(super) fn doubts(&self, name: &str, id: &str) -> bool {
		self.unsettled.contains_key(name) || self.claimed(id)
	}

	/// Whether an unsettled name claims the identifier `id`.
	pub(super) fn claimed(&self, id: &str) -> bool {
		let mut claims = self.unsettled.values().flatten();
		claims.any(|claim| claim.to_string() == id)
	}
}

/// Read the records. A name with two identifiers or only retired ones is left
/// out of the ids, so that no folder is linked to it, and listed as unsettled.
pub(super) fn recorded_ids(data_dir: &Path) -> io::Result<Recorded> {
	let registry = Registry::load(&registry::path(data_dir))?;
	let external = Registry::load(&registry::external_path(data_dir))?;
	let rows =
		super::startup::dynamic_on_disk(&data_dir.join(crate::directory_store::DYNAMIC_FILE))
			.map_err(|error| io::Error::other(error.to_string()))?;
	// Per name, the live identifiers and the retired ones.
	let mut claims: HashMap<String, (HashSet<AccountId>, HashSet<AccountId>)> = HashMap::new();
	// A tombstone of either registry wins over every other copy.
	let mut give = |name: &str, id: AccountId| {
		let (live, dead) = claims.entry(name.to_string()).or_default();
		match registry.is_tombstoned(id) || external.is_tombstoned(id) {
			true => dead.insert(id),
			false => live.insert(id),
		};
	};
	for entry in &external.accounts {
		give(&entry.name, entry.id);
	}
	for entry in &registry.accounts {
		if entry.source == Source::Static {
			give(&entry.name, entry.id);
		}
	}
	// A dynamic account exists only while it has a row.
	for row in &rows {
		let kept = registry
			.live(Source::Dynamic, &row.name)
			.map(|entry| entry.id);
		for id in [row.id, kept].into_iter().flatten() {
			give(&row.name, id);
		}
	}
	for gone in registry.tombstones.iter().chain(&external.tombstones) {
		give(&gone.name, gone.id);
	}
	let mut recorded = Recorded {
		ids: Vec::new(),
		unsettled: HashMap::new(),
	};
	for (name, (live, dead)) in claims {
		match live.iter().next() {
			Some(id) if live.len() == 1 => recorded.ids.push((name, *id)),
			Some(_) => {
				recorded.unsettled.insert(name, live);
			}
			None => {
				recorded.unsettled.insert(name, dead);
			}
		}
	}
	Ok(recorded)
}
