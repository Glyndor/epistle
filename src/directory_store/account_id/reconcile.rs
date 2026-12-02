//! The rule that decides which identifier an account holds.
//!
//! An identifier counts only when the registry and the marker name the same
//! one, the registry has no tombstone for it and the row in `accounts.toml`,
//! when it has the field, agrees. In every other case the account gets a new
//! identifier and every identifier seen for it is retired.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use super::AccountId;
use super::marker::{self, Marker};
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
fn judge(copy: Option<AccountId>, marker: Marker, live: Option<AccountId>) -> Verdict {
	if let (Some(live), Some(on_disk)) = (live, marker.id())
		&& live == on_disk
		&& copy.is_none_or(|copy| copy == live)
	{
		return Verdict::Keep(live);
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

/// Give every account the identifier the rule allows. `dynamic` is the
/// content of `accounts.toml`, changed in place; `registry` is changed in
/// place and the caller writes it. With `dry_run` no marker is written, so
/// the caller can tell whether anything would change without touching the
/// disk. Returns what changed and the identifier of each static account.
pub(super) fn run(
	data_dir: &Path,
	dynamic: &mut [DynamicAccount],
	static_names: &[String],
	registry: &mut Registry,
	dry_run: bool,
) -> (IdSummary, HashMap<String, AccountId>) {
	let now = registry::now();
	let mut summary = IdSummary::default();
	let mut keep: HashSet<AccountId> = HashSet::new();
	registry.dedupe();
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
				keep.insert(id);
			}
			Verdict::Replace { seen, first } => {
				let id = AccountId::new();
				if !dry_run && let Err(error) = marker::install(data_dir, &account.name, id) {
					// Without the marker the identifier would not hold at the
					// next start, so the account keeps what it had.
					tracing::warn!(
						account = %crate::log_id::account(&account.name),
						%error,
						"cannot write the account identifier marker; the account keeps its identifier for now"
					);
					keep.extend(live);
					continue;
				}
				for old in &seen {
					registry.retire(*old, &account.name, &now);
				}
				registry.insert(id, &account.name, Source::Dynamic, &now);
				account.id = Some(id);
				keep.insert(id);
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
	(summary, statics)
}
