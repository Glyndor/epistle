//! A folder with no link belongs to whoever holds its identifier, never to
//! whoever holds its name.

use std::path::{Path, PathBuf};

use super::*;
use crate::directory_store::removal::{QueuePolicy, remove_account};
use crate::directory_store::trace::{found, orphans, purge};
use crate::directory_store::{AccountStore, DynamicAccount};

pub(super) fn data_dir() -> (tempfile::TempDir, PathBuf) {
	let guard = tempfile::tempdir().expect("tempdir");
	let data = guard.path().canonicalize().expect("canonical");
	(guard, data)
}

pub(super) fn open(data: &Path) -> AccountStore {
	AccountStore::open(
		data,
		vec!["example.org".to_string()],
		std::collections::HashMap::new(),
		Vec::new(),
	)
	.expect("store")
}

pub(super) fn add(store: &AccountStore) -> Result<(), crate::directory_store::StoreError> {
	store.add(DynamicAccount {
		name: "alice".to_string(),
		addresses: vec!["alice@example.org".to_string()],
		password_hash: "$argon2id$placeholder".to_string(),
		..DynamicAccount::default()
	})
}

pub(super) fn put(folder: &Path, text: &str) {
	std::fs::create_dir_all(folder.join("new")).expect("inbox");
	std::fs::write(folder.join(format!("new/{text}.eml")), text).expect("message");
}

/// What a move of `alice` leaves when it stops between the rename and the
/// link: her folder under `id`, holding the message `old`.
pub(super) fn half_moved(data: &Path, id: AccountId) -> PathBuf {
	let root = data.join("accounts");
	put(&root.join("alice"), "old");
	assert!(prepare_container(&root).expect("container"));
	write_record(&root.join("alice"), "alice").expect("record");
	let folder = root.join(BY_ID).join(id.to_string());
	std::fs::rename(root.join("alice"), &folder).expect("rename");
	folder
}

/// Whether the account `name` reads the message `text`.
pub(super) fn reads(data: &Path, name: &str, text: &str) -> bool {
	AccountName::new(name)
		.expect("name")
		.root(data)
		.is_ok_and(|root| root.as_path().join(format!("new/{text}.eml")).is_file())
}

pub(super) fn id_of(store: &AccountStore) -> AccountId {
	store
		.accounts_with_ids()
		.into_iter()
		.find(|(name, _)| name == "alice")
		.expect("alice")
		.1
}

#[tokio::test]
async fn a_name_removed_and_given_again_never_reads_the_folder_of_a_stopped_move() {
	let (_guard, data) = data_dir();
	let store = open(&data);
	let spool = crate::storage::FsSpool::open(&data).expect("spool");
	add(&store).expect("add");
	let former = id_of(&store);
	let folder = half_moved(&data, former);

	remove_account(&store, &spool, &data, "alice", QueuePolicy::Drain, None)
		.await
		.expect("remove");
	assert!(!folder.exists(), "the removal left the mail");
	add(&store).expect("add again");
	assert_ne!(id_of(&store), former);
	adopt(&data, &store.accounts_with_ids()).expect("start");

	assert!(!reads(&data, "alice", "old"), "mail of the former holder");
}

#[test]
fn an_unlinked_folder_is_a_leftover_of_its_name_until_it_is_purged() {
	let (_guard, data) = data_dir();
	let folder = half_moved(&data, AccountId::new());

	let listed = found(&data, "alice").expect("found");
	assert!(
		listed
			.iter()
			.any(|place| place.starts_with("accounts/by-id/")),
		"{listed:?}"
	);
	assert_eq!(
		orphans(&data, |_| false).expect("orphans"),
		vec!["alice".to_string()]
	);
	let store = open(&data);
	assert!(add(&store).is_err(), "the name was given over the mail");
	// A start with no account of that name links nothing.
	adopt(&data, &[]).expect("start");
	assert!(std::fs::symlink_metadata(data.join("accounts/alice")).is_err());

	purge(&data, "alice").expect("purge");

	assert!(!folder.exists());
	add(&store).expect("the name is free");
}

#[test]
fn a_live_account_is_never_set_aside_for_the_folder_of_another_identifier() {
	let (_guard, data) = data_dir();
	let stale = half_moved(&data, AccountId::new());
	put(&data.join("accounts/alice"), "live");
	let current = AccountId::new();

	adopt(&data, &[("alice".to_string(), current)]).expect("start");

	assert!(reads(&data, "alice", "live"));
	assert!(!reads(&data, "alice", "old"), "mail of the former holder");
	assert!(stale.join("new/old.eml").is_file());
	assert_eq!(
		std::fs::read_dir(data.join("accounts").join(BY_ID))
			.expect("by-id")
			.count(),
		3,
		"the mark, the folder of the account and the stale one"
	);
}

#[test]
fn a_link_that_cannot_be_made_is_made_later_for_the_same_identifier_only() {
	use std::os::unix::fs::PermissionsExt;

	let (_guard, data) = data_dir();
	let id = AccountId::new();
	half_moved(&data, id);
	let alice = [("alice".to_string(), id)];
	let root = data.join("accounts");
	let mode = |mode| std::fs::set_permissions(&root, std::fs::Permissions::from_mode(mode));

	mode(0o500).expect("close");
	let started = adopt(&data, &alice);
	let listed = found(&data, "alice");
	mode(0o700).expect("open");

	assert!(started.is_err(), "the link was made");
	assert!(!listed.expect("found").is_empty(), "the mail is not seen");
	adopt(&data, &alice).expect("start");
	assert!(reads(&data, "alice", "old"));
}

/// `alice` linked to the folder of an earlier holder of the name.
pub(super) fn stale_link(data: &Path, store: &AccountStore) -> PathBuf {
	add(store).expect("add");
	let former = AccountId::new();
	let folder = half_moved(data, former);
	std::fs::write(folder.join(".retired"), "").expect("that holder was retired");
	link(&data.join("accounts"), "alice", &former.to_string()).expect("stale link");
	folder
}

#[test]
fn a_link_to_another_identifier_is_removed_at_start() {
	let (_guard, data) = data_dir();
	let store = open(&data);
	let folder = stale_link(&data, &store);
	let accounts = store.accounts_with_ids();
	assert!(pending(&data, &accounts).expect("pending"));

	adopt(&data, &accounts).expect("start");

	assert!(!reads(&data, "alice", "old"), "mail of the former holder");
	assert!(folder.join("new/old.eml").is_file());
	assert!(!pending(&data, &accounts).expect("pending"));
}

#[tokio::test]
async fn removing_the_account_leaves_the_folder_a_stale_link_led_to() {
	let (_guard, data) = data_dir();
	let store = open(&data);
	let spool = crate::storage::FsSpool::open(&data).expect("spool");
	let folder = stale_link(&data, &store);
	adopt(&data, &store.accounts_with_ids()).expect("start");

	remove_account(&store, &spool, &data, "alice", QueuePolicy::Drain, None)
		.await
		.expect("remove");

	assert!(
		folder.join("new/old.eml").is_file(),
		"the removal took the mail of the former holder"
	);
}

#[test]
fn a_folder_is_not_set_aside_while_a_delivery_is_in_flight() {
	let (_guard, data) = data_dir();
	let id = AccountId::new();
	half_moved(&data, id);
	let made = data.join("accounts/alice");
	put(&made, "first");
	let lock = crate::smtp::quota::delivery_lock_for(&data, "alice");
	let held = lock.lock().expect("delivery");
	let waits =
		crate::storage::lock::reached::watch(&crate::smtp::quota::admission_wait::watch_key(&lock));

	let start = {
		let data = data.clone();
		std::thread::spawn(move || adopt(&data, &[("alice".to_string(), id)]))
	};
	for _ in 0..500 {
		if waits.available_permits() > 0 || start.is_finished() {
			break;
		}
		std::thread::sleep(std::time::Duration::from_millis(10));
	}

	assert!(!start.is_finished(), "the start did not wait");
	assert!(made.is_dir() && !made.is_symlink(), "moved under it");
	put(&made, "second");
	drop(held);
	start.join().expect("join").expect("start");
	assert!(made.is_symlink());
}

#[test]
fn a_name_given_again_while_serving_does_not_follow_the_former_link() {
	let (_guard, data) = data_dir();
	let store = open(&data);
	store.hold_links();
	let accounts = data.join("accounts");
	let alice = AccountName::new("alice").expect("name");

	add(&store).expect("add");
	let former = AccountId::new();
	half_moved(&data, former);
	link(&accounts, "alice", &former.to_string()).expect("link");

	assert!(alice.root(&data).is_err(), "another identifier");
	let id = id_of(&store).to_string();
	std::fs::remove_file(accounts.join("alice")).expect("unlink");
	std::fs::create_dir_all(accounts.join("by-id").join(&id)).expect("folder");
	link(&accounts, "alice", &id).expect("link");
	alice.root(&data).expect("its own folder");
}

/// Polls the mirror of `store` for up to five seconds; `true` once a read of
/// it is refused, which is the case while a writer holds its write lock.
fn mirror_refused(store: &AccountStore) -> bool {
	let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
	loop {
		match store.dynamic.try_read() {
			Err(std::sync::TryLockError::WouldBlock) => return true,
			Ok(guard) => drop(guard),
			Err(std::sync::TryLockError::Poisoned(_)) => panic!("store lock poisoned"),
		}
		if std::time::Instant::now() >= deadline {
			return false;
		}
		std::thread::sleep(std::time::Duration::from_millis(5));
	}
}

#[test]
fn a_reload_does_not_publish_the_new_list_while_the_mirror_still_holds_the_old_one() {
	let (_guard, data) = data_dir();
	let store = open(&data);
	store.hold_links();
	// Another store writes the row, as the CLI does; this one only reloads.
	add(&open(&data)).expect("add by another store");
	let external = store.external_ids.write().expect("store lock");
	let (refused, reloaded) = std::thread::scope(|scope| {
		let worker = scope.spawn(|| store.reload_accounts());
		let refused = mirror_refused(&store);
		drop(external);
		(refused, worker.join().expect("reload thread"))
	});
	assert!(
		refused,
		"the mirror stayed readable while the new list was being published: a load could publish the list the reload replaces"
	);
	reloaded.expect("reload");
	assert!(
		store
			.accounts_with_ids()
			.iter()
			.any(|(name, _)| name == "alice"),
		"alice is not among the accounts with identifiers after the reload"
	);
}

#[test]
fn an_add_does_not_publish_the_new_list_while_the_mirror_still_holds_the_old_one() {
	let (_guard, data) = data_dir();
	let store = open(&data);
	store.hold_links();
	let external = store.external_ids.write().expect("store lock");
	let (refused, added) = std::thread::scope(|scope| {
		let writer = scope.spawn(|| add(&store));
		let refused = mirror_refused(&store);
		drop(external);
		(refused, writer.join().expect("add thread"))
	});
	assert!(
		refused,
		"the mirror stayed readable while the new list was being published: a load could publish the list the add replaces"
	);
	added.expect("add");
	assert!(
		store
			.accounts_with_ids()
			.iter()
			.any(|(name, _)| name == "alice"),
		"alice is not among the accounts with identifiers after the add"
	);
}
