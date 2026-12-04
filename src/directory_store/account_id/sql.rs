//! Live registry identifiers for additive SQL writes.

use super::registry::{self, Registry};
use std::path::Path;

pub(crate) fn sql_account_ids(data_dir: &Path) -> std::io::Result<Vec<(String, uuid::Uuid)>> {
	// The accounts the store knows come first: a lookup takes the first match.
	let registry = Registry::load(&registry::path(data_dir))?;
	let mut live = live_of(&registry);
	// The registry of the external directories is read only to export what it
	// holds, never to issue an identifier, so a file that cannot be read gives
	// no identifier of its own accounts and does not stop the export of the
	// others. The writer of that file refuses to go on over it.
	match Registry::load(&registry::external_path(data_dir)) {
		Ok(external) => live.extend(live_of(&external)),
		Err(error) => tracing::warn!(
			%error,
			"the accounts of the external directories are written to the database without an identifier until their registry is repaired or removed"
		),
	}
	Ok(live)
}

/// The names and identifiers of the entries of `registry` that were not retired.
fn live_of(registry: &Registry) -> Vec<(String, uuid::Uuid)> {
	registry
		.accounts
		.iter()
		.filter(|entry| !registry.is_tombstoned(entry.id))
		.map(|entry| (entry.name.clone(), entry.id.0))
		.collect()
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

	#[test]
	fn an_unreadable_external_registry_does_not_hide_the_accounts_the_store_knows() {
		let dir = tempfile::tempdir().unwrap();
		let known = AccountId::new();
		let mut main = Registry::default();
		main.insert(known, "known", Source::Dynamic, "now");
		main.save(&registry::path(dir.path())).unwrap();
		std::fs::write(registry::external_path(dir.path()), "this is [not toml").unwrap();
		assert_eq!(
			sql_account_ids(dir.path()).unwrap(),
			vec![("known".into(), known.0)]
		);
	}

	#[test]
	fn the_external_accounts_follow_the_ones_the_store_knows() {
		let dir = tempfile::tempdir().unwrap();
		let (known, listed, dropped) = (AccountId::new(), AccountId::new(), AccountId::new());
		let mut main = Registry::default();
		main.insert(known, "known", Source::Dynamic, "now");
		main.save(&registry::path(dir.path())).unwrap();
		let mut external = Registry::default();
		external.insert(listed, "listed", Source::Sql, "now");
		external.insert(dropped, "dropped", Source::Ldap, "now");
		external.retire(dropped, "dropped", "later");
		external.save(&registry::external_path(dir.path())).unwrap();
		assert_eq!(
			sql_account_ids(dir.path()).unwrap(),
			vec![("known".into(), known.0), ("listed".into(), listed.0)]
		);
	}
}
