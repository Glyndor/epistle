//! The rule that decides which identifier an account holds.
//!
//! An identifier counts when the registry names one for the account, the
//! marker does not name a different one, and the row in `accounts.toml`, when
//! it has the field, agrees. An absent marker is tolerated when the row
//! carries the identifier. In every other case the account gets a new
//! identifier and the identifiers seen for it are retired, but never one the
//! registry lists for another account. Before any of this, an identifier the
//! registry lost is taken back from the folders on disk (see [`super::recover`]).

use std::collections::{HashMap, HashSet};
use std::path::Path;

use super::AccountId;
use super::marker::{self, Marker};
use super::recover;
use super::registry::{self, Registry, Source};
use super::startup::IdSummary;
use crate::directory_store::DynamicAccount;

/// What the three copies of a dynamic account's identifier say.
enum Verdict {
	/// They agree on this identifier.
	Keep(AccountId),
	/// They do not, or one is missing.
	Replace {
		/// Every identifier any copy named, each once.
		seen: Vec<AccountId>,
		/// Nothing named one: an account that predates the identifier.
		first: bool,
	},
}

/// Judge one dynamic account. `live` is the registry's entry for the name,
/// which [`Registry::live`] already withholds when its identifier is retired.
/// The marker corroborates: one that names another identifier, or is not an
/// identifier, disagrees; one that is absent counts only when the row carries
/// the identifier, because without the row and the marker nothing shows that
/// the account is the one the registry knew.
fn judge(copy: Option<AccountId>, marker: Marker, live: Option<AccountId>) -> Verdict {
	if let Some(live) = live {
		let marker_agrees = match marker {
			Marker::Valid(on_disk) => on_disk == live,
			Marker::Absent => copy == Some(live),
			Marker::Unreadable => false,
		};
		if marker_agrees && copy.is_none_or(|copy| copy == live) {
			return Verdict::Keep(live);
		}
	}
	let mut seen: Vec<AccountId> = Vec::new();
	for id in [copy, marker.id(), live].into_iter().flatten() {
		if !seen.contains(&id) {
			seen.push(id);
		}
	}
	let first = seen.is_empty() && marker == Marker::Absent;
	Verdict::Replace { seen, first }
}

/// What a pass decided.
pub(super) struct Outcome {
	/// What changed.
	pub(super) summary: IdSummary,
	/// The identifier of each static account.
	pub(super) statics: HashMap<String, AccountId>,
	/// The markers to write once the registry and `accounts.toml` hold the
	/// identifiers: an account name and its identifier.
	pub(super) markers: Vec<(String, AccountId)>,
}

/// Give every account the identifier the rule allows. `dynamic` is the
/// content of `accounts.toml`, changed in place; `registry` is changed in
/// place. Nothing is written: the caller saves the registry, lets the store
/// write `accounts.toml`, and then writes the markers.
/// Retire here what the registry of the external directories retired: an
/// identifier with a tombstone there is valid for no account. One that cannot
/// be read is reported by [`recover::run`].
fn retire_as_external(data_dir: &Path, registry: &mut Registry, now: &str) {
	let Ok(external) = Registry::load(&registry::external_path(data_dir)) else {
		return;
	};
	for stone in external.tombstones {
		if registry.accounts.iter().any(|entry| entry.id == stone.id) {
			registry.retire(stone.id, &stone.name, now);
		}
	}
}

pub(super) fn run(
	data_dir: &Path,
	dynamic: &mut [DynamicAccount],
	static_names: &[String],
	registry: &mut Registry,
) -> Outcome {
	let now = registry::now();
	let mut summary = IdSummary::default();
	let mut keep: HashSet<AccountId> = HashSet::new();
	let mut markers = Vec::new();
	registry.dedupe();
	retire_as_external(data_dir, registry, &now);
	summary.restored += recover::run(data_dir, dynamic, static_names, registry, &now);
	for account in dynamic.iter_mut() {
		let marker = marker::read(data_dir, &account.name);
		let live = registry
			.live(Source::Dynamic, &account.name)
			.map(|entry| entry.id);
		match judge(account.id, marker, live) {
			Verdict::Keep(id) => {
				if account.id != Some(id) {
					account.id = Some(id);
					summary.restored += 1;
				}
				// A mailbox that has appeared since gets its marker.
				if marker == Marker::Absent && marker::has_directory(data_dir, &account.name) {
					summary.markers += 1;
					markers.push((account.name.clone(), id));
				}
				keep.insert(id);
			}
			Verdict::Replace { seen, first } => {
				let id = AccountId::new();
				for old in &seen {
					registry.retire_owned(Source::Dynamic, &account.name, *old, &now);
				}
				registry.insert(id, &account.name, Source::Dynamic, &now);
				account.id = Some(id);
				keep.insert(id);
				markers.push((account.name.clone(), id));
				if first {
					summary.assigned += 1;
				} else {
					summary.replaced += 1;
					tracing::warn!(
						account = %crate::log_id::account(&account.name),
						retired = seen.len(),
						"the registry, the marker and accounts.toml did not agree on the account identifier; a new one was issued and the old ones are retired"
					);
				}
			}
		}
	}
	let mut statics = HashMap::new();
	for name in static_names {
		if statics.contains_key(name) {
			continue;
		}
		let id = match registry.live(Source::Static, name) {
			Some(entry) => entry.id,
			None => {
				let id = AccountId::new();
				registry.insert(id, name, Source::Static, &now);
				summary.assigned += 1;
				id
			}
		};
		keep.insert(id);
		statics.insert(name.clone(), id);
	}
	// An entry for an account that is gone, or that holds another
	// identifier now, is retired: a later account of that name starts new.
	summary.retired = registry.retire_unlisted(&keep, &now);
	Outcome {
		summary,
		statics,
		markers,
	}
}
