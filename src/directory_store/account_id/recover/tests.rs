//! What recovery leaves alone.

use std::path::Path;

use super::*;

const NOW: &str = "2026-01-01T00:00:00Z";

fn alice(id: AccountId) -> DynamicAccount {
	DynamicAccount {
		name: "alice".to_string(),
		id: Some(id),
		..DynamicAccount::default()
	}
}

fn folder(data: &Path, id: AccountId) -> std::path::PathBuf {
	let folder = data.join("accounts").join(BY_ID).join(id.to_string());
	std::fs::create_dir_all(&folder).expect("folder");
	std::fs::write(folder.join(".account-name"), "alice\n").expect("record");
	folder
}

#[test]
fn a_row_and_a_link_that_disagree_take_nothing_back() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (row, led) = (AccountId::new(), AccountId::new());
	folder(dir.path(), row);
	std::os::unix::fs::symlink(format!("by-id/{led}"), dir.path().join("accounts/alice"))
		.expect("link");
	let mut registry = Registry::default();

	let taken = run(dir.path(), &[alice(row)], &[], &mut registry, NOW);

	assert_eq!(taken, 0);
	assert!(registry.accounts.is_empty());
	assert!(registry.tombstones.is_empty());
}

#[test]
fn a_retired_identifier_still_listed_as_live_is_retired_and_not_restored() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = AccountId::new();
	std::fs::write(folder(dir.path(), id).join(RETIRED), "").expect("retired");
	let mut registry = Registry::default();
	registry.insert(id, "alice", Source::Dynamic, NOW);

	let taken = run(dir.path(), &[alice(id)], &[], &mut registry, NOW);

	assert_eq!(taken, 0);
	assert!(registry.live(Source::Dynamic, "alice").is_none());
	assert!(registry.is_tombstoned(id));
}

fn ordered(last: u8) -> AccountId {
	format!("00000000-0000-7000-8000-00000000000{last}")
		.parse()
		.expect("identifier")
}

fn linked(data: &Path, id: AccountId) -> std::path::PathBuf {
	let folder = folder(data, id);
	std::os::unix::fs::symlink(format!("by-id/{id}"), data.join("accounts/alice")).expect("link");
	folder
}

fn live(registry: &Registry) -> Option<AccountId> {
	registry
		.live(Source::Dynamic, "alice")
		.map(|entry| entry.id)
}

#[test]
fn a_row_and_a_link_that_agree_take_the_identifier_back() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = AccountId::new();
	linked(dir.path(), id);
	let mut registry = Registry::default();

	assert_eq!(run(dir.path(), &[alice(id)], &[], &mut registry, NOW), 1);
	assert_eq!(live(&registry), Some(id));
}

#[test]
fn only_a_newer_identifier_replaces_the_one_listed() {
	for (listed, found, taken) in [(1, 2, 1), (2, 1, 0)] {
		let dir = tempfile::tempdir().expect("tempdir");
		linked(dir.path(), ordered(found));
		let mut registry = Registry::default();
		registry.insert(ordered(listed), "alice", Source::Dynamic, NOW);

		let rows = [alice(ordered(found))];

		assert_eq!(run(dir.path(), &rows, &[], &mut registry, NOW), taken);
		assert_eq!(live(&registry), Some(ordered(2)));
		assert_eq!(registry.is_tombstoned(ordered(1)), taken == 1);
	}
}

#[test]
fn a_marker_that_disagrees_or_cannot_be_read_takes_nothing_back() {
	for readable in [true, false] {
		let dir = tempfile::tempdir().expect("tempdir");
		let id = AccountId::new();
		let marker = linked(dir.path(), id).join("account.id");
		if readable {
			std::fs::write(marker, format!("{}\n", AccountId::new())).expect("marker");
		} else {
			std::fs::create_dir(marker).expect("unreadable marker");
		}
		let mut registry = Registry::default();

		assert_eq!(run(dir.path(), &[alice(id)], &[], &mut registry, NOW), 0);
		assert!(registry.accounts.is_empty());
	}
}

#[test]
fn a_retired_or_already_listed_identifier_is_not_taken_back() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = AccountId::new();
	linked(dir.path(), id);
	let mut retired = Registry::default();
	retired.insert(id, "alice", Source::Dynamic, NOW);
	retired.retire_owned(Source::Dynamic, "alice", id, NOW);
	let mut another = Registry::default();
	another.insert(id, "bob", Source::Dynamic, NOW);

	for registry in [&mut retired, &mut another] {
		assert_eq!(run(dir.path(), &[alice(id)], &[], registry, NOW), 0);
		assert!(live(registry).is_none());
	}
}

#[test]
fn retired_identifiers_mark_the_folders_that_are_there() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (kept, gone) = (AccountId::new(), AccountId::new());
	let there = folder(dir.path(), kept);
	let mut registry = Registry::default();
	for (id, name) in [(kept, "alice"), (gone, "bob")] {
		registry.insert(id, name, Source::Dynamic, NOW);
		registry.retire_owned(Source::Dynamic, name, id, NOW);
	}

	mark_retired(dir.path(), &registry);

	assert!(there.join(RETIRED).is_file());
	assert!(!there.with_file_name(gone.to_string()).exists());
}

/// The external account `alice` was moved to its folder, and its name is now a
/// local account's: what recovery takes back for that one.
fn taken_by_the_new_holder(data: &Path, external: &Registry, dynamic: bool) -> usize {
	external
		.save(&registry::external_path(data))
		.expect("external registry");
	let rows = [DynamicAccount {
		name: "alice".to_string(),
		..DynamicAccount::default()
	}];
	let statics = ["alice".to_string()];
	let (rows, statics): (&[_], &[_]) = match dynamic {
		true => (&rows, &[]),
		false => (&[], &statics),
	};
	let mut registry = Registry::default();
	run(data, rows, statics, &mut registry, NOW)
}

#[test]
fn an_identifier_of_an_external_account_is_not_a_local_accounts_to_take_back() {
	for (dynamic, retired) in [(false, false), (false, true), (true, false), (true, true)] {
		let dir = tempfile::tempdir().expect("tempdir");
		let id = AccountId::new();
		linked(dir.path(), id);
		let mut external = Registry::default();
		external.insert(id, "alice", Source::Sql, NOW);
		if retired {
			external.retire(id, "alice", NOW);
		}

		let taken = taken_by_the_new_holder(dir.path(), &external, dynamic);

		assert_eq!(taken, 0, "dynamic {dynamic}, retired {retired}");
	}
}

#[test]
fn an_external_registry_that_cannot_be_read_takes_nothing_back() {
	for dynamic in [false, true] {
		let dir = tempfile::tempdir().expect("tempdir");
		linked(dir.path(), AccountId::new());
		std::fs::write(registry::external_path(dir.path()), "[[account]\n").expect("damaged");
		let rows = match dynamic {
			true => vec![DynamicAccount {
				name: "alice".to_string(),
				..DynamicAccount::default()
			}],
			false => Vec::new(),
		};
		let statics = match dynamic {
			true => Vec::new(),
			false => vec!["alice".to_string()],
		};
		let mut registry = Registry::default();

		let taken = run(dir.path(), &rows, &statics, &mut registry, NOW);

		assert_eq!(taken, 0, "dynamic {dynamic}");
	}
}

#[test]
fn a_folder_retired_by_the_external_registry_stays_retired_after_a_restart() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = AccountId::new();
	let folder = linked(dir.path(), id);
	let mut external = Registry::default();
	external.retire(id, "alice", NOW);
	external
		.save(&registry::external_path(dir.path()))
		.expect("external registry");

	mark_external_retired(dir.path());
	std::fs::remove_file(registry::external_path(dir.path())).expect("lost since");
	let mut registry = Registry::default();
	let taken = run(dir.path(), &[], &["alice".to_string()], &mut registry, NOW);

	assert!(folder.join(RETIRED).is_file());
	assert_eq!(taken, 0);
}
