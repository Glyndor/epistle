//! Live registry identifiers for additive SQL writes.

use super::registry::{self, Registry};
use std::path::Path;

pub(crate) fn sql_account_ids(data_dir: &Path) -> std::io::Result<Vec<(String, uuid::Uuid)>> {
	let registry = Registry::load(&registry::path(data_dir))?;
	Ok(registry
		.accounts
		.iter()
		.filter(|entry| !registry.is_tombstoned(entry.id))
		.map(|entry| (entry.name.clone(), entry.id.0))
		.collect())
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::directory_store::account_id::{AccountId, registry::Source};

	#[test]
	fn only_live_identifiers_are_exported() {
		let dir = tempfile::tempdir().unwrap();
		let mut registry = Registry::default();
		let live = AccountId::new();
		let retired = AccountId::new();
		registry.insert(live, "live", Source::Dynamic, "now");
		registry.insert(retired, "retired", Source::Dynamic, "now");
		registry.retire(retired, "retired", "later");
		registry.save(&registry::path(dir.path())).unwrap();
		assert_eq!(
			sql_account_ids(dir.path()).unwrap(),
			vec![("live".into(), live.0)]
		);
	}
}
