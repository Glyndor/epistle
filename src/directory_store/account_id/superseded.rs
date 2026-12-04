//! The identifiers that the startup pass replaced, so that the records that
//! carry one of them can be given the identifier that took its place.

use std::collections::HashMap;

use super::AccountId;

/// For each account (by lowercase name) whose identifier was replaced: the
/// identifiers that were retired and the one that replaces them.
pub type Superseded = HashMap<String, (Vec<AccountId>, AccountId)>;

/// The identifier that took the place of `stored`, when `stored` is one the
/// account `name` held and lost. `None` for a record without an identifier,
/// for one that holds an identifier nobody replaced, and for a name whose
/// identifier was never replaced.
pub fn replacement(
	superseded: &Superseded,
	name: &str,
	stored: Option<AccountId>,
) -> Option<AccountId> {
	let stored = stored?;
	let (retired, new) = superseded.get(&name.to_ascii_lowercase())?;
	retired.contains(&stored).then_some(*new)
}

/// Add what one pass replaced to `held`. An account replaced twice keeps the
/// identifiers of both passes, all pointing at the latest one.
pub(super) fn record(held: &mut Superseded, passes: Vec<(String, Vec<AccountId>, AccountId)>) {
	for (name, retired, new) in passes {
		let entry = held
			.entry(name.to_ascii_lowercase())
			.or_insert_with(|| (Vec::new(), new));
		entry.0.extend(retired);
		entry.1 = new;
	}
}
