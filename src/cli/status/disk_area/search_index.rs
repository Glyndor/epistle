//! The accounts whose mail does not fit a search index.

use std::path::Path;

use super::super::report::{AreaReport, Item, Level};
use crate::search::{indexer, rebuild};
use crate::util::path_component::AccountName;

/// The accounts left without an index because they are too large for one.
pub(super) fn too_large(data_dir: &Path) -> Vec<String> {
	indexer::list_accounts(data_dir)
		.into_iter()
		.filter(|name| {
			AccountName::new(name)
				.ok()
				.and_then(|name| name.root(data_dir).ok())
				.is_some_and(|root| rebuild::too_large(root.as_path()))
		})
		.collect()
}

/// `area` with one warning for each of `accounts`.
pub(super) fn report(mut area: AreaReport, accounts: Vec<String>) -> AreaReport {
	for account in accounts {
		area.status = area.status.max(Level::Warn);
		area.items.push(Item::new(
			"search index",
			Level::Warn,
			format!("{account}: too large to index; its searches read the messages"),
		));
	}
	area
}
