//! The registry while the account folders are under `accounts/by-id`: the
//! held form that an older release refuses, and the old form that it reads
//! once the folders are back.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use super::super::super::registry::{self, Entry, Form, Registry, Source, Tombstone};
use super::super::holder_tests::{add, data_dir, id_of, open, put};
use super::super::*;
use crate::directory_store::removal::{QueuePolicy, remove_account};
use crate::directory_store::{DynamicAccount, SqlAccount};
use crate::storage::lock::{FileLock, LOCK_WAIT};
use crate::storage::locked::lock_path;
use crate::util::path_component::linked_id;

/// The registry as release 0.19.2 declares it, copied from that release. Its
/// `account` key is a list, and its parse refuses a file where it is a string.
mod zero_nineteen {
	use serde::Deserialize;

	use crate::directory_store::account_id::AccountId;

	#[derive(Debug, Deserialize)]
	#[serde(rename_all = "lowercase")]
	pub(super) enum Zero19Source {
		Dynamic,
		Static,
		Sql,
		Ldap,
	}

	// The fields are the ones 0.19.2 declares; only the parse matters here.
	#[allow(dead_code)]
	#[derive(Debug, Deserialize)]
	pub(super) struct Zero19Entry {
		pub(super) id: AccountId,
		pub(super) name: String,
		pub(super) source: Zero19Source,
		pub(super) created_at: String,
	}

	#[allow(dead_code)]
	#[derive(Debug, Deserialize)]
	pub(super) struct Zero19Tombstone {
		pub(super) id: AccountId,
		pub(super) name: String,
		pub(super) deleted_at: String,
	}

	#[derive(Debug, Default, Deserialize)]
	pub(super) struct Zero19Registry {
		#[serde(default, rename = "account")]
		pub(super) accounts: Vec<Zero19Entry>,
		#[serde(default, rename = "tombstone")]
		pub(super) tombstones: Vec<Zero19Tombstone>,
	}
}

use zero_nineteen::Zero19Registry;

const ALICE_ID: &str = "0195f0c0-1111-7000-8000-000000000001";
const GONE_ID: &str = "0195f0c0-1111-7000-8000-000000000002";
const CAROL_ID: &str = "0195f0c0-1111-7000-8000-000000000003";
const NOW: &str = "2026-01-01T00:00:00Z";

/// The registry file under `data`, as it is on disk.
fn text_of(path: &Path) -> String {
	fs::read_to_string(path).expect("registry file")
}

/// The identifiers and names a registry holds, in order.
fn listed(reg: &Registry) -> Vec<(AccountId, String)> {
	reg.accounts
		.iter()
		.map(|entry| (entry.id, entry.name.clone()))
		.collect()
}

/// The same, as release 0.19.2 reads them.
fn zero_listed(reg: &Zero19Registry) -> Vec<(AccountId, String)> {
	reg.accounts
		.iter()
		.map(|entry| (entry.id, entry.name.clone()))
		.collect()
}

/// Whether release 0.19.2 refuses the file at `path`.
fn zero_refuses(path: &Path) -> bool {
	toml::from_str::<Zero19Registry>(&text_of(path)).is_err()
}

/// A tombstone for an identifier that no account holds.
fn a_tombstone() -> Tombstone {
	Tombstone {
		id: AccountId::from_str(GONE_ID).expect("id"),
		name: "gone".to_string(),
		deleted_at: NOW.to_string(),
	}
}

/// A registry with alice's identifier and one tombstone, in the old form.
fn seed_old_form(data: &Path, id: AccountId) {
	let reg = Registry {
		accounts: vec![Entry {
			id,
			name: "alice".to_string(),
			source: Source::Dynamic,
			created_at: NOW.to_string(),
		}],
		tombstones: vec![a_tombstone()],
	};
	reg.save_as(&registry::path(data), Form::Old).expect("seed");
}

/// Alice with her folder, in a store that holds her. Returns her identifier.
fn alice(data: &Path) -> AccountId {
	let store = open(data);
	add(&store).expect("add");
	put(&data.join("accounts/alice"), "old");
	id_of(&store)
}

fn moved(data: &Path, name: &str) -> bool {
	linked_id(&data.join("accounts").join(name)).is_some()
}

#[test]
fn after_adopt_an_older_release_refuses_the_registry_and_the_accounts_stay() {
	let (_guard, data) = data_dir();
	let id = alice(&data);
	seed_old_form(&data, id);
	let before = Registry::load(&registry::path(&data)).expect("before");

	adopt(&data, &open(&data).accounts_with_ids()).expect("start");

	assert!(moved(&data, "alice"), "the folder did not move");
	assert!(
		zero_refuses(&registry::path(&data)),
		"0.19.2 reads the file"
	);
	let after = Registry::load(&registry::path(&data)).expect("after");
	assert_eq!(listed(&after), listed(&before));
	assert_eq!(after.tombstones.len(), 1);
	assert_eq!(after.tombstones[0].id, a_tombstone().id);
}

#[test]
fn after_give_back_an_older_release_reads_the_same_accounts() {
	let (_guard, data) = data_dir();
	let id = alice(&data);
	seed_old_form(&data, id);
	adopt(&data, &open(&data).accounts_with_ids()).expect("start");

	give_back(&data).expect("give back");

	assert!(!moved(&data, "alice"), "the folder did not go back");
	let zero = toml::from_str::<Zero19Registry>(&text_of(&registry::path(&data)))
		.expect("0.19.2 reads the old form");
	let now = Registry::load(&registry::path(&data)).expect("now");
	assert_eq!(zero_listed(&zero), listed(&now));
	assert_eq!(zero.tombstones.len(), 1);
	assert!(text_of(&registry::path(&data)).contains("[[account]]"));
}

#[test]
fn a_start_stopped_after_the_registry_is_held_is_finished_by_the_next() {
	let (_guard, data) = data_dir();
	let id = alice(&data);
	seed_old_form(&data, id);
	let before = Registry::load(&registry::path(&data)).expect("before");

	// The first start stops here: the registry is held, no folder has moved.
	held::hold_before_move(&data, true, LOCK_WAIT).expect("hold");
	assert!(!moved(&data, "alice"));
	assert!(zero_refuses(&registry::path(&data)));

	adopt(&data, &open(&data).accounts_with_ids()).expect("next start");

	assert!(moved(&data, "alice"), "the next start did not finish");
	assert!(zero_refuses(&registry::path(&data)));
	let after = Registry::load(&registry::path(&data)).expect("after");
	assert_eq!(listed(&after), listed(&before));
}

#[test]
fn a_registry_that_cannot_be_written_moves_no_folder() {
	let (_guard, data) = data_dir();
	let id = alice(&data);
	seed_old_form(&data, id);
	// The external registry is a directory: it can be read by no one.
	fs::create_dir(registry::external_path(&data)).expect("directory in its place");

	assert!(adopt(&data, &open(&data).accounts_with_ids()).is_err());

	assert!(!moved(&data, "alice"), "a folder moved");
	assert!(!data.join("accounts").join(BY_ID).exists());
}

#[test]
fn the_external_registry_is_held_and_given_back_like_the_main_one() {
	let (_guard, data) = data_dir();
	let carol = AccountId::from_str(CAROL_ID).expect("id");
	put(&data.join("accounts/carol"), "old");
	let external = registry::external_path(&data);
	let reg = Registry {
		accounts: vec![Entry {
			id: carol,
			name: "carol".to_string(),
			source: Source::Sql,
			created_at: NOW.to_string(),
		}],
		tombstones: Vec::new(),
	};
	reg.save_as(&external, Form::Old).expect("seed");

	adopt(&data, &[("carol".to_string(), carol)]).expect("start");

	assert!(moved(&data, "carol"));
	assert!(zero_refuses(&external), "0.19.2 reads the external file");
	assert_eq!(
		listed(&Registry::load(&external).expect("held")),
		listed(&reg)
	);

	give_back(&data).expect("give back");

	assert!(!moved(&data, "carol"));
	let zero = toml::from_str::<Zero19Registry>(&text_of(&external)).expect("0.19.2 reads it");
	assert_eq!(zero_listed(&zero), listed(&reg));
}

#[tokio::test]
async fn new_accounts_and_removals_while_held_keep_the_held_form() {
	let (_guard, data) = data_dir();
	let id = alice(&data);
	seed_old_form(&data, id);
	adopt(&data, &open(&data).accounts_with_ids()).expect("start");
	let store = open(&data);
	let spool = crate::storage::FsSpool::open(&data).expect("spool");

	store
		.add(DynamicAccount {
			name: "bob".to_string(),
			addresses: vec!["bob@example.org".to_string()],
			password_hash: "$argon2id$placeholder".to_string(),
			..DynamicAccount::default()
		})
		.expect("add bob");
	assert!(
		zero_refuses(&registry::path(&data)),
		"bob made the file old"
	);
	remove_account(&store, &spool, &data, "alice", QueuePolicy::Drain, None)
		.await
		.expect("remove alice");

	assert!(
		zero_refuses(&registry::path(&data)),
		"removal made the file old"
	);
	let table: toml::Table = toml::from_str(&text_of(&registry::path(&data))).expect("table");
	assert!(table["account"].is_str(), "the held form lost its note");
	let now = Registry::load(&registry::path(&data)).expect("now");
	assert!(now.accounts.iter().any(|entry| entry.name == "bob"));
	assert!(!now.accounts.iter().any(|entry| entry.name == "alice"));
}

#[test]
fn a_file_with_a_list_and_a_holder_is_refused() {
	let (_guard, data) = data_dir();
	let path = registry::path(&data);
	let entry = format!(
		"id = \"{ALICE_ID}\"\nname = \"alice\"\nsource = \"dynamic\"\ncreated_at = \"{NOW}\"\n"
	);
	fs::write(&path, format!("[[account]]\n{entry}\n[[holder]]\n{entry}")).expect("write");

	assert!(Registry::parse(&text_of(&path)).is_none());
	let error = Registry::load(&path).expect_err("both keys");
	assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}

#[test]
fn a_registry_of_develop_with_moved_folders_in_the_old_form_is_converted() {
	let (_guard, data) = data_dir();
	let id = alice(&data);
	seed_old_form(&data, id);
	adopt(&data, &open(&data).accounts_with_ids()).expect("start");
	// A build of develop wrote the old form over the moved folders.
	let before = Registry::load(&registry::path(&data)).expect("before");
	before
		.save_as(&registry::path(&data), Form::Old)
		.expect("old form");
	assert!(!zero_refuses(&registry::path(&data)));

	adopt(&data, &open(&data).accounts_with_ids()).expect("next start");

	assert!(zero_refuses(&registry::path(&data)), "not converted");
	let after = Registry::load(&registry::path(&data)).expect("after");
	assert_eq!(listed(&after), listed(&before));
}

#[test]
fn a_pass_that_moves_no_folder_leaves_both_files_in_the_old_form() {
	let (_guard, data) = data_dir();
	let id = alice(&data);
	seed_old_form(&data, id);
	// Data that is not an account folder takes the name of the container.
	let by_id = data.join("accounts").join(BY_ID);
	fs::create_dir(&by_id).expect("by-id");
	fs::write(by_id.join("stray"), "not a folder").expect("stray");

	assert_eq!(
		adopt(&data, &[("alice".to_string(), id)]).expect("start"),
		0
	);

	assert!(!moved(&data, "alice"), "a folder moved");
	assert!(
		!zero_refuses(&registry::path(&data)),
		"0.19.2 refuses it for nothing"
	);
	assert!(text_of(&registry::path(&data)).contains("[[account]]"));
}

#[test]
fn a_registry_lock_held_by_another_stops_the_hold_and_the_moves() {
	let (_guard, data) = data_dir();
	let id = alice(&data);
	seed_old_form(&data, id);
	let before = text_of(&registry::path(&data));
	let lock = lock_path(&data.join(crate::directory_store::DYNAMIC_FILE));
	// Another holder: the lock order forbids a second acquisition on this thread.
	let (ready_tx, ready_rx) = std::sync::mpsc::channel();
	let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
	let other = std::thread::spawn(move || {
		let _busy = FileLock::acquire_within(&lock, LOCK_WAIT).expect("busy");
		ready_tx.send(()).expect("ready");
		let _ = done_rx.recv();
	});
	ready_rx.recv().expect("held by the other");

	assert!(held::hold_before_move(&data, true, Duration::ZERO).is_err());
	assert!(adopt_within(&data, &[("alice".to_string(), id)], Duration::ZERO).is_err());

	assert!(!moved(&data, "alice"), "a folder moved");
	assert_eq!(text_of(&registry::path(&data)), before);
	done_tx.send(()).expect("release");
	other.join().expect("other holder");
}

#[test]
fn a_registry_that_is_not_toml_is_not_changed_and_nothing_moves() {
	let (_guard, data) = data_dir();
	let id = alice(&data);
	let garbage = "this is = [ not toml";
	fs::write(registry::path(&data), garbage).expect("garbage");

	assert!(held::hold_before_move(&data, true, LOCK_WAIT).is_err());
	// adopt stops before the hold, as the registry cannot be read: nothing moves.
	assert_eq!(
		adopt(&data, &[("alice".to_string(), id)]).expect("adopt"),
		0
	);

	assert!(!moved(&data, "alice"), "a folder moved");
	assert_eq!(text_of(&registry::path(&data)), garbage);
}

#[test]
fn source_and_created_at_survive_the_hold_and_the_release() {
	let (_guard, data) = data_dir();
	let carol = AccountId::from_str(CAROL_ID).expect("id");
	put(&data.join("accounts/carol"), "old");
	let reg = Registry {
		accounts: vec![Entry {
			id: carol,
			name: "carol".to_string(),
			source: Source::Sql,
			created_at: NOW.to_string(),
		}],
		tombstones: Vec::new(),
	};
	reg.save_as(&registry::path(&data), Form::Old)
		.expect("seed");

	adopt(&data, &[("carol".to_string(), carol)]).expect("start");
	let held = Registry::load(&registry::path(&data)).expect("held");
	assert!(matches!(held.accounts[0].source, Source::Sql));
	assert_eq!(held.accounts[0].created_at, NOW);

	give_back(&data).expect("give back");
	let old = Registry::load(&registry::path(&data)).expect("old");
	assert!(matches!(old.accounts[0].source, Source::Sql));
	assert_eq!(old.accounts[0].created_at, NOW);
}

#[test]
fn give_back_without_an_accounts_directory_returns_zero_and_the_old_form() {
	let (_guard, data) = data_dir();
	let id = alice(&data);
	seed_old_form(&data, id);
	held::hold_before_move(&data, true, LOCK_WAIT).expect("hold");
	assert!(zero_refuses(&registry::path(&data)));
	fs::remove_dir_all(data.join("accounts")).expect("no accounts directory");

	assert_eq!(give_back(&data).expect("give back"), 0);

	assert!(
		!zero_refuses(&registry::path(&data)),
		"the old form was not written"
	);
}

#[test]
fn the_external_registry_settled_while_the_mark_is_there_is_held() {
	let (_guard, data) = data_dir();
	fs::create_dir_all(data.join("accounts")).expect("accounts");
	prepare_container(&data.join("accounts")).expect("container");
	let store = open(&data);
	store.assign_account_ids().expect("assign");

	store.set_sql_accounts(vec![SqlAccount {
		name: "carol".to_string(),
		addresses: vec!["carol@example.org".to_string()],
		password_hash: None,
	}]);

	let external = registry::external_path(&data);
	assert!(zero_refuses(&external), "the external file is not held");
	let held = Registry::load(&external).expect("held");
	assert!(held.live(Source::Sql, "carol").is_some());
}

#[cfg(unix)]
#[test]
fn the_held_registry_is_written_with_mode_0600() {
	let (_guard, data) = data_dir();
	let id = alice(&data);
	seed_old_form(&data, id);

	held::hold_before_move(&data, true, LOCK_WAIT).expect("hold");

	let mode = fs::metadata(registry::path(&data))
		.expect("metadata")
		.permissions()
		.mode();
	assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn a_registry_with_tombstones_only_is_held_and_keeps_them() {
	let (_guard, data) = data_dir();
	fs::create_dir_all(data.join("accounts")).expect("accounts");
	prepare_container(&data.join("accounts")).expect("container");
	let reg = Registry {
		accounts: Vec::new(),
		tombstones: vec![a_tombstone()],
	};

	reg.save(&registry::path(&data)).expect("save");

	assert!(zero_refuses(&registry::path(&data)), "0.19.2 reads it");
	let now = Registry::load(&registry::path(&data)).expect("held");
	assert_eq!(now.tombstones.len(), 1);
	assert_eq!(now.tombstones[0].id, a_tombstone().id);
}

#[test]
fn a_string_under_account_that_is_not_the_held_note_is_refused_unchanged() {
	let (_guard, data) = data_dir();
	let path = registry::path(&data);
	let entry = format!(
		"id = \"{ALICE_ID}\"\nname = \"alice\"\nsource = \"dynamic\"\ncreated_at = \"{NOW}\"\n"
	);
	fs::write(
		&path,
		format!("account = \"a note of another kind\"\n\n[[holder]]\n{entry}"),
	)
	.expect("write");
	let before = fs::read(&path).expect("bytes before");

	assert!(Registry::parse(&text_of(&path)).is_none());
	let error = Registry::load(&path).expect_err("another note");
	assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
	let message = error.to_string();
	assert!(message.contains("account-ids.toml"), "{message}");
	assert!(!message.contains("a note of another kind"), "{message}");
	assert!(!message.contains("alice"), "{message}");
	assert_eq!(fs::read(&path).expect("bytes after"), before);
}

#[test]
fn the_held_form_with_no_holder_list_is_an_empty_registry() {
	let (_guard, data) = data_dir();
	let path = registry::path(&data);
	Registry::default()
		.save_as(&path, Form::Held)
		.expect("held");
	let table: toml::Table = toml::from_str(&text_of(&path)).expect("table");
	assert!(!table.contains_key("holder"), "no holder list is written");
	assert!(table["account"].is_str(), "the held note is kept");

	let parsed = Registry::parse(&text_of(&path)).expect("the held form");
	assert!(parsed.accounts.is_empty());
	assert!(parsed.tombstones.is_empty());
	assert!(Registry::load(&path).expect("load").accounts.is_empty());
}

#[test]
fn rewrite_of_a_registry_that_is_not_there_writes_nothing() {
	let (_guard, data) = data_dir();
	let path = registry::path(&data);

	super::rewrite(&path, Form::Held, &lock_path(&path), LOCK_WAIT).expect("rewrite");

	assert!(!path.exists());
	assert!(!lock_path(&path).exists());
}
