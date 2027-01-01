//! What a rollback has not given back to its name.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io;
use std::path::Path;

use super::{BY_ID, accounts_dir, is_container};
use crate::directory_store::account_id::AccountId;

/// The accounts that still have a folder under `by-id`, their own or a set
/// aside one: a release that reads `accounts/<name>` only does not see that
/// mail. A folder whose identifier no account holds now is not counted: no
/// release reaches it through a name.
pub(crate) fn left_under_by_id(data_dir: &Path) -> io::Result<Vec<String>> {
	let Some(root) = accounts_dir(data_dir)? else {
		return Ok(Vec::new());
	};
	if !is_container(&root, BY_ID) {
		return Ok(Vec::new());
	}
	let holders: HashMap<AccountId, String> =
		crate::directory_store::account_id::recorded::recorded_ids(data_dir)?
			.ids
			.into_iter()
			.map(|(name, id)| (id, name))
			.collect();
	let mut left = BTreeSet::new();
	for entry in fs::read_dir(root.join(BY_ID))? {
		let entry = entry?;
		if !entry.file_type()?.is_dir() {
			continue;
		}
		let folder = entry.file_name();
		let holder = folder
			.to_str()
			// A set aside folder is called `<id>.aside-<uuid>`.
			.and_then(|name| name.split('.').next())
			.and_then(|id| id.parse::<AccountId>().ok())
			.and_then(|id| holders.get(&id));
		if let Some(name) = holder {
			left.insert(name.clone());
		}
	}
	Ok(left.into_iter().collect())
}
