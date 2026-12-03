//! The identifiers of the live accounts, kept from the last read of the
//! registry file.

use std::path::Path;
use std::sync::Arc;

use crate::directory_store::AccountId;
use crate::directory_store::account_id::registry::{self, Registry, Source};
use crate::directory_store::account_id::{cache, folder};

const NOW: &str = "2026-12-02T10:00:00Z";

/// Write a registry that gives each name its identifier, as the server does:
/// through a staging file and a rename.
fn save(dir: &Path, accounts: &[(&str, AccountId)]) {
	let mut registry = Registry::default();
	for (name, id) in accounts {
		registry.insert(*id, name, Source::Dynamic, NOW);
	}
	registry.save(&registry::path(dir)).expect("save");
}

#[test]
fn the_table_follows_the_file_and_is_kept_while_the_file_does_not_change() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (first, second) = (AccountId::new(), AccountId::new());
	assert_eq!(
		folder::current_id(dir.path(), "alice").expect("no file"),
		None,
		"no registry, no identifier"
	);

	save(dir.path(), &[("alice", first)]);
	assert_eq!(
		folder::current_id(dir.path(), "alice").expect("first"),
		Some(first)
	);
	assert_eq!(folder::current_id(dir.path(), "bob").expect("bob"), None);
	let kept = cache::ids(dir.path()).expect("ids");
	assert!(
		Arc::ptr_eq(&kept, &cache::ids(dir.path()).expect("ids")),
		"the file was not read again"
	);

	// The same size, the same name and another identifier: only the file
	// differs.
	save(dir.path(), &[("alice", second)]);
	assert_eq!(
		folder::current_id(dir.path(), "alice").expect("second"),
		Some(second)
	);

	let mut registry = Registry::load(&registry::path(dir.path())).expect("load");
	registry.retire(second, "alice", NOW);
	registry.save(&registry::path(dir.path())).expect("save");
	assert_eq!(
		folder::current_id(dir.path(), "alice").expect("retired"),
		None,
		"a retired identifier is never current"
	);
}

#[test]
fn a_registry_that_cannot_be_read_is_an_error_and_is_not_kept() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = AccountId::new();
	save(dir.path(), &[("alice", id)]);
	assert_eq!(
		folder::current_id(dir.path(), "alice").expect("current"),
		Some(id)
	);

	std::fs::write(registry::path(dir.path()), "[[account\n").expect("corrupt");
	assert!(folder::current_id(dir.path(), "alice").is_err());
	assert!(folder::current_id(dir.path(), "alice").is_err());

	save(dir.path(), &[("alice", id)]);
	assert_eq!(
		folder::current_id(dir.path(), "alice").expect("repaired"),
		Some(id)
	);
}
