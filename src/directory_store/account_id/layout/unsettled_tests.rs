//! What a command does through the link of a name the records give two
//! identifiers, or only a retired one.

use std::path::{Path, PathBuf};

use super::super::registry::{self, Registry, Source};
use super::holder_tests::{add, data_dir, id_of, open, put};
use super::*;
use crate::directory_store::AccountStore;
use crate::directory_store::removal::{QueuePolicy, remove_account};
use crate::util::path_component::{AccountName, BY_ID};

const NOW: &str = "2026-01-01T00:00:00Z";

#[derive(Clone, Copy, Debug)]
enum Doubt {
	TwoIdentifiers,
	Retired,
}

/// `alice`, unsettled, with her link leading to a folder of her name that
/// nothing else records, holding the message `old`.
fn unsettled(data: &Path, doubt: Doubt) -> (AccountStore, PathBuf) {
	let store = open(data);
	add(&store).expect("add");
	let own = id_of(&store);
	match doubt {
		Doubt::TwoIdentifiers => {
			let mut external = Registry::default();
			external.insert(AccountId::new(), "alice", Source::Sql, NOW);
			external
				.save(&registry::external_path(data))
				.expect("external registry");
		}
		Doubt::Retired => {
			let path = registry::path(data);
			let mut local = Registry::load(&path).expect("registry");
			local.retire(own, "alice", NOW);
			local.save(&path).expect("save");
		}
	}
	(store, linked(data, AccountId::new()))
}

/// `accounts/alice` leading to the folder of `id`, which records her name and
/// holds the message `old`.
fn linked(data: &Path, id: AccountId) -> PathBuf {
	let id = id.to_string();
	let accounts = data.join("accounts");
	let folder = accounts.join(BY_ID).join(&id);
	put(&folder, "old");
	std::fs::write(accounts.join(BY_ID).join(CONTAINER_MARK), "").expect("mark");
	std::fs::write(folder.join(NAME_RECORD), "alice\n").expect("record");
	let link = accounts.join("alice");
	if std::fs::symlink_metadata(&link).is_ok() {
		std::fs::remove_dir_all(&link).expect("unused folder");
	}
	std::os::unix::fs::symlink(format!("{BY_ID}/{id}"), link).expect("link");
	folder
}

/// What a start does with the identifiers and the folders.
fn start(store: &AccountStore) {
	store.assign_account_ids().expect("assign");
}

/// The rest of a start, after [`start`].
fn settle(data: &Path, store: &AccountStore) {
	let accounts = store.accounts_with_ids();
	assert!(pending(data, &accounts).expect("look"));
	adopt(data, &accounts).expect("settle");
}

fn refused(data: &Path) -> bool {
	let name = AccountName::new("alice").expect("name");
	command_root(data, &name)
		.err()
		.is_some_and(|error| error.to_string().contains("start the server"))
}

/// The registry of this server listing the static account `alice`.
fn listed(data: &Path) -> AccountId {
	std::fs::create_dir_all(data.join("accounts")).expect("accounts");
	assert!(prepare_container(&data.join("accounts")).expect("container"));
	let id = AccountId::new();
	let mut local = Registry::default();
	local.insert(id, "alice", Source::Static, NOW);
	local.save(&registry::path(data)).expect("registry");
	id
}

/// The link is gone, the folder is kept and `alice` is commanded again.
fn settled(data: &Path, folder: &Path) -> bool {
	!refused(data)
		&& folder.join("new/old.eml").is_file()
		&& std::fs::symlink_metadata(data.join("accounts/alice")).is_err()
}

#[test]
fn a_start_settles_the_link_of_an_account_that_is_gone() {
	let (_guard, data) = data_dir();
	let folder = linked(&data, listed(&data));
	let store = open(&data);

	start(&store);
	assert!(refused(&data));
	settle(&data, &store);

	assert!(settled(&data, &folder));
}

#[test]
fn an_external_tombstone_refuses_until_a_start_gives_a_new_identifier() {
	let (_guard, data) = data_dir();
	let id = listed(&data);
	let folder = linked(&data, id);
	let mut external = Registry::default();
	external.retire(id, "alice", NOW);
	external
		.save(&registry::external_path(&data))
		.expect("external registry");
	let store = AccountStore::open(
		&data,
		vec!["example.org".to_string()],
		std::collections::HashMap::new(),
		vec![static_alice()],
	)
	.expect("store");
	assert!(refused(&data));

	start(&store);
	settle(&data, &store);

	assert_ne!(id_of(&store), id);
	assert!(settled(&data, &folder));
}

#[test]
fn a_live_account_of_an_external_directory_is_moved_back_as_before() {
	let (_guard, data) = data_dir();
	std::fs::create_dir_all(data.join("accounts")).expect("accounts");
	assert!(prepare_container(&data.join("accounts")).expect("container"));
	let id = AccountId::new();
	let mut external = Registry::default();
	external.insert(id, "alice", Source::Sql, NOW);
	external
		.save(&registry::external_path(&data))
		.expect("external registry");
	linked(&data, id);

	let moved = give_back(&data).expect("moved back");

	assert_eq!(moved, 1);
	assert!(data.join("accounts/alice/new/old.eml").is_file());
}

fn static_alice() -> crate::config::Account {
	crate::config::Account {
		send: None,
		receive: None,
		name: "alice".to_string(),
		addresses: vec!["alice@example.org".to_string()],
		password_hash: None,
		catch_all: Vec::new(),
		quota_bytes: None,
		forward: Vec::new(),
		forward_keep_local: true,
		display_name: None,
		allowed_protocols: None,
	}
}

fn kept(data: &Path, folder: &Path) -> bool {
	folder.join("new/old.eml").is_file() && std::fs::read_link(data.join("accounts/alice")).is_ok()
}

#[tokio::test]
async fn a_removal_is_refused_and_destroys_nothing() {
	for doubt in [Doubt::TwoIdentifiers, Doubt::Retired] {
		let (_guard, data) = data_dir();
		let (store, folder) = unsettled(&data, doubt);
		let spool = crate::storage::FsSpool::open(&data).expect("spool");

		let removed =
			remove_account(&store, &spool, &data, "alice", QueuePolicy::Drain, None).await;

		let error = removed.err().map(|error| error.to_string());
		assert!(
			error.is_some_and(|error| error.contains("start the server")),
			"{doubt:?}"
		);
		assert!(kept(&data, &folder), "{doubt:?}");
		assert!(store.dynamic("alice").is_some(), "{doubt:?}");
	}
}

#[test]
fn a_write_command_is_refused() {
	for doubt in [Doubt::TwoIdentifiers, Doubt::Retired] {
		let (_guard, data) = data_dir();
		let (_store, folder) = unsettled(&data, doubt);
		let name = AccountName::new("alice").expect("name");

		let root = command_root(&data, &name);

		let error = root.err().map(|error| error.to_string());
		assert!(
			error.is_some_and(|error| error.contains("start the server")),
			"{doubt:?}"
		);
		assert!(kept(&data, &folder), "{doubt:?}");
	}
}

#[test]
fn a_move_back_to_names_does_not_rename_the_folder() {
	let (_guard, data) = data_dir();
	let (_store, folder) = unsettled(&data, Doubt::TwoIdentifiers);

	let moved = give_back(&data);

	assert!(moved.is_err(), "{moved:?}");
	assert!(kept(&data, &folder));
}

#[test]
fn a_move_back_to_names_drops_the_link_to_the_folder_of_a_retired_identifier() {
	let (_guard, data) = data_dir();
	let (_store, folder) = unsettled(&data, Doubt::Retired);
	std::fs::write(folder.join(".retired"), "").expect("retired");

	give_back(&data).expect("nothing to rename");

	assert!(folder.join("new/old.eml").is_file());
	assert!(std::fs::symlink_metadata(data.join("accounts/alice")).is_err());
}

#[test]
fn a_healthy_name_is_still_commanded_and_moved_back() {
	let (_guard, data) = data_dir();
	let store = open(&data);
	add(&store).expect("add");
	put(&data.join("accounts/alice"), "mine");
	adopt(&data, &store.accounts_with_ids()).expect("move");
	let name = AccountName::new("alice").expect("name");

	command_root(&data, &name).expect("served");
	let moved = give_back(&data).expect("moved back");

	assert_eq!(moved, 1);
	assert!(data.join("accounts/alice/new/mine.eml").is_file());
}

#[test]
fn the_link_of_a_retired_identifier_under_an_unconfigured_name_is_removed() {
	let (_guard, data) = data_dir();
	let accounts = data.join("accounts");
	std::fs::create_dir_all(&accounts).expect("accounts");
	assert!(prepare_container(&accounts).expect("container"));
	let id = AccountId::new();
	let mut local = Registry::default();
	local.retire(id, "old", NOW);
	local.save(&registry::path(&data)).expect("registry");
	let folder = accounts.join(BY_ID).join(id.to_string());
	put(&folder, "old");
	std::fs::write(folder.join(NAME_RECORD), "old\n").expect("record");
	let link = accounts.join("old");
	std::os::unix::fs::symlink(format!("{BY_ID}/{id}"), &link).expect("link");

	assert!(pending(&data, &[]).expect("look"));
	relink(&data, &[]).expect("relink");

	assert!(std::fs::symlink_metadata(&link).is_err());
	assert!(folder.join("new/old.eml").is_file());
}

#[tokio::test]
async fn a_local_tombstone_over_a_live_external_identifier_refuses() {
	let (_guard, data) = data_dir();
	let store = open(&data);
	add(&store).expect("add");
	let id = id_of(&store);
	let mut external = Registry::default();
	external.insert(id, "alice", Source::Sql, NOW);
	external
		.save(&registry::external_path(&data))
		.expect("external registry");
	let path = registry::path(&data);
	let mut local = Registry::load(&path).expect("registry");
	local.retire(id, "alice", NOW);
	local.save(&path).expect("save");
	let folder = linked(&data, id);
	let spool = crate::storage::FsSpool::open(&data).expect("spool");

	let removed = remove_account(&store, &spool, &data, "alice", QueuePolicy::Drain, None).await;

	let error = removed.err().map(|error| error.to_string());
	assert!(error.is_some_and(|error| error.contains("start the server")));
	assert!(refused(&data));
	assert!(kept(&data, &folder));
}

#[test]
fn an_earlier_identifier_retired_in_the_external_registry_does_not_unsettle_a_name() {
	let (_guard, data) = data_dir();
	let id = listed(&data);
	let folder = linked(&data, id);
	let mut external = Registry::default();
	external.retire(AccountId::new(), "alice", NOW);
	external
		.save(&registry::external_path(&data))
		.expect("external registry");
	let name = AccountName::new("alice").expect("name");

	command_root(&data, &name).expect("served");

	assert!(kept(&data, &folder));
	assert!(data.join("accounts/alice/new/old.eml").is_file());
}
