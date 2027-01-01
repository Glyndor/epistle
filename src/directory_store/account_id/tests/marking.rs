//! The pass that writes the markers of directories made while the server runs.

use std::path::Path;
use std::sync::{Arc, Barrier};

use super::fixtures::{dynamic, make_directory, open, registry, write_marker};
use crate::directory_store::account_id::registry::{self as registry_file, Registry, Source};
use crate::directory_store::{AccountId, AccountStore, SqlAccount};
use crate::storage::lock::FileLock;
use crate::storage::locked::lock_path;

/// A store over `dir` with a dynamic account `bob` whose directory is made
/// after the add, so that no marker exists until a pass writes one.
fn bob_with_a_new_directory(dir: &Path) -> (AccountStore, AccountId) {
	let store = open(dir, &[]);
	store.add(dynamic("bob")).expect("add bob");
	make_directory(dir, "bob");
	let id = store.account_id("bob").expect("bob has an identifier");
	(store, id)
}

/// The marker text of `name`, or `None` when there is no marker file.
fn marker_or_none(dir: &Path, name: &str) -> Option<String> {
	std::fs::read_to_string(dir.join("accounts").join(name).join("account.id")).ok()
}

#[test]
fn a_directory_made_after_open_gets_its_marker_once() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path(), &[]);
	store.add(dynamic("bob")).expect("add bob");
	let id = store.account_id("bob").expect("bob has an identifier");
	assert_eq!(store.mark_new_directories().expect("pass"), 0);
	assert_eq!(marker_or_none(dir.path(), "bob"), None, "no directory yet");
	make_directory(dir.path(), "bob");
	assert_eq!(store.mark_new_directories().expect("pass"), 1);
	assert_eq!(
		marker_or_none(dir.path(), "bob"),
		Some(format!("{id}\n")),
		"the marker holds the live identifier"
	);
	assert_eq!(store.mark_new_directories().expect("second pass"), 0);
}

#[test]
fn an_account_without_a_directory_writes_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path(), &[]);
	store.add(dynamic("bob")).expect("add bob");
	assert_eq!(store.mark_new_directories().expect("pass"), 0);
	assert!(!dir.path().join("accounts").join("bob").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_name_removed_and_made_again_between_the_readings_gets_the_new_identifier() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, old) = bob_with_a_new_directory(dir.path());
	let store = Arc::new(store);
	let mut paused = crate::pause::hold(
		"account_markers_between_the_readings",
		&dir.path().to_string_lossy(),
	);
	let pass = Arc::clone(&store);
	let call = std::thread::spawn(move || pass.mark_new_directories());
	assert!(paused.reached().await, "the pass reached the pause");
	store.remove("bob").expect("remove bob");
	store.add(dynamic("bob")).expect("add bob again");
	make_directory(dir.path(), "bob");
	let new = store.account_id("bob").expect("bob has an identifier");
	assert_ne!(new, old);
	drop(paused);
	assert_eq!(call.join().expect("joined").expect("pass"), 0);
	let text = marker_or_none(dir.path(), "bob").unwrap_or_default();
	assert!(
		!text.contains(&old.to_string()),
		"the old identifier was written: {text}"
	);
	// `add` wrote the new identifier itself (the directory existed), so the
	// second pass has nothing left to write.
	assert_eq!(store.mark_new_directories().expect("second pass"), 0);
	assert_eq!(marker_or_none(dir.path(), "bob"), Some(format!("{new}\n")));
}

#[test]
fn a_marker_of_another_identifier_is_left_alone() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, _) = bob_with_a_new_directory(dir.path());
	let other = format!("{}\n", AccountId::new());
	write_marker(dir.path(), "bob", &other);
	assert_eq!(store.mark_new_directories().expect("pass"), 0);
	assert_eq!(marker_or_none(dir.path(), "bob"), Some(other));
}

#[test]
fn a_static_and_an_external_account_get_their_markers() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path(), &["carol"]);
	// The start registers the static accounts; `open` alone does not.
	store.assign_account_ids().expect("assign identifiers");
	let carol = registry(dir.path())
		.live(Source::Static, "carol")
		.map(|entry| entry.id)
		.expect("carol is registered");
	let external_path = registry_file::external_path(dir.path());
	let mut external = Registry::load(&external_path).expect("external registry");
	let dave = AccountId::new();
	external.insert(dave, "dave", Source::Sql, &registry_file::now());
	external
		.save(&external_path)
		.expect("save external registry");
	make_directory(dir.path(), "carol");
	make_directory(dir.path(), "dave");
	assert_eq!(store.mark_new_directories().expect("pass"), 2);
	assert_eq!(
		marker_or_none(dir.path(), "carol"),
		Some(format!("{carol}\n"))
	);
	assert_eq!(
		marker_or_none(dir.path(), "dave"),
		Some(format!("{dave}\n"))
	);
}

#[test]
fn a_pass_does_not_rewrite_accounts_toml() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, _) = bob_with_a_new_directory(dir.path());
	let path = dir.path().join("accounts.toml");
	let bytes = std::fs::read(&path).expect("accounts.toml");
	let modified = std::fs::metadata(&path)
		.expect("metadata")
		.modified()
		.expect("mtime");
	assert_eq!(store.mark_new_directories().expect("pass"), 1);
	assert_eq!(std::fs::read(&path).expect("accounts.toml"), bytes);
	assert_eq!(
		std::fs::metadata(&path)
			.expect("metadata")
			.modified()
			.expect("mtime"),
		modified
	);
}

#[test]
fn two_passes_at_once_end_with_one_marker() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, id) = bob_with_a_new_directory(dir.path());
	let store = Arc::new(store);
	let barrier = Arc::new(Barrier::new(2));
	let passes: Vec<_> = (0..2)
		.map(|_| {
			let store = Arc::clone(&store);
			let barrier = Arc::clone(&barrier);
			std::thread::spawn(move || {
				barrier.wait();
				store.mark_new_directories()
			})
		})
		.collect();
	let written: usize = passes
		.into_iter()
		.map(|pass| pass.join().expect("joined").expect("pass"))
		.sum();
	assert_eq!(written, 1);
	assert_eq!(marker_or_none(dir.path(), "bob"), Some(format!("{id}\n")));
}

/// A store over `dir` with `count` dynamic accounts, each with a directory
/// that was made after its add, so no marker exists yet.
fn many_accounts_with_new_directories(dir: &Path, count: usize) -> AccountStore {
	let store = open(dir, &[]);
	for index in 0..count {
		let name = format!("user{index:03}");
		store.add(dynamic(&name)).expect("add account");
		make_directory(dir, &name);
	}
	store
}

#[test]
fn three_hundred_new_directories_get_their_markers_in_one_pass() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = many_accounts_with_new_directories(dir.path(), 300);
	assert_eq!(store.mark_new_directories().expect("pass"), 300);
	for index in 0..300 {
		let name = format!("user{index:03}");
		let id = store.account_id(&name).expect("identifier");
		assert_eq!(marker_or_none(dir.path(), &name), Some(format!("{id}\n")));
	}
	assert_eq!(store.mark_new_directories().expect("second pass"), 0);
}

/// The SQL account `name`, as the SQL directory lists it.
fn sql(name: &str) -> SqlAccount {
	SqlAccount {
		name: name.to_string(),
		addresses: vec![format!("{name}@example.org")],
		password_hash: None,
	}
}

#[test]
fn an_external_account_waits_while_the_external_registry_is_locked() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, bob) = bob_with_a_new_directory(dir.path());
	let external_path = registry_file::external_path(dir.path());
	let mut external = Registry::load(&external_path).expect("external registry");
	let dave = AccountId::new();
	external.insert(dave, "dave", Source::Sql, &registry_file::now());
	external
		.save(&external_path)
		.expect("save external registry");
	make_directory(dir.path(), "dave");
	let held = FileLock::acquire(&lock_path(&external_path)).expect("hold the external registry");
	assert_eq!(
		store
			.mark_new_directories()
			.expect("pass under a held lock"),
		1
	);
	assert_eq!(
		marker_or_none(dir.path(), "dave"),
		None,
		"a marker was written under a busy external lock"
	);
	assert_eq!(
		marker_or_none(dir.path(), "bob"),
		Some(format!("{bob}\n")),
		"the local account waited for the external one"
	);
	drop(held);
	assert_eq!(
		store
			.mark_new_directories()
			.expect("second pass once the lock is released"),
		1
	);
	assert_eq!(
		marker_or_none(dir.path(), "dave"),
		Some(format!("{dave}\n")),
		"the external account did not get its marker on the next pass"
	);
}

#[test]
fn a_local_account_is_marked_while_the_external_registry_is_locked() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, bob) = bob_with_a_new_directory(dir.path());
	let external_path = registry_file::external_path(dir.path());
	let _held = FileLock::acquire(&lock_path(&external_path)).expect("hold the external registry");
	assert_eq!(
		store
			.mark_new_directories()
			.expect("a local candidate under a held external lock"),
		1
	);
	assert_eq!(
		marker_or_none(dir.path(), "bob"),
		Some(format!("{bob}\n")),
		"the local account was not marked"
	);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_external_registry_stays_locked_until_the_markers_are_installed() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path(), &[]);
	store.assign_account_ids().expect("assign");
	store.set_sql_accounts(vec![sql("dave")]);
	let dave = store.account_id("dave").expect("dave has an identifier");
	make_directory(dir.path(), "dave");
	let store = Arc::new(store);
	let external_path = registry_file::external_path(dir.path());
	let mut paused = crate::pause::hold(
		"account_markers_after_the_verification",
		&dir.path().to_string_lossy(),
	);
	let pass = Arc::clone(&store);
	let call = std::thread::spawn(move || pass.mark_new_directories());
	assert!(paused.reached().await, "the pass reached the pause");
	let probe = FileLock::try_acquire(&lock_path(&external_path)).expect("probe the external lock");
	assert!(
		probe.is_none(),
		"the external registry was not locked until the markers were installed"
	);
	drop(probe);
	drop(paused);
	assert_eq!(call.join().expect("joined").expect("pass"), 1);
	assert_eq!(
		marker_or_none(dir.path(), "dave"),
		Some(format!("{dave}\n"))
	);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_external_name_retired_and_issued_again_between_the_readings_never_gets_the_old_identifier()
 {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path(), &[]);
	store.assign_account_ids().expect("assign");
	store.set_sql_accounts(vec![sql("dave")]);
	let old = store.account_id("dave").expect("first identifier");
	make_directory(dir.path(), "dave");
	let store = Arc::new(store);
	let mut paused = crate::pause::hold(
		"account_markers_between_the_readings",
		&dir.path().to_string_lossy(),
	);
	let pass = Arc::clone(&store);
	let call = std::thread::spawn(move || pass.mark_new_directories());
	assert!(paused.reached().await, "the pass reached the pause");
	store.set_sql_accounts(vec![]);
	store.set_sql_accounts(vec![sql("dave")]);
	let new = store.account_id("dave").expect("listed again");
	assert_ne!(new, old);
	drop(paused);
	call.join().expect("joined").expect("pass");
	let text = marker_or_none(dir.path(), "dave").unwrap_or_default();
	assert!(
		!text.contains(&old.to_string()),
		"the retired identifier was written: {text}"
	);
	store.mark_new_directories().expect("second pass");
	assert_eq!(marker_or_none(dir.path(), "dave"), Some(format!("{new}\n")));
}

#[test]
fn a_pass_over_accounts_that_all_have_markers_takes_no_lock() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = many_accounts_with_new_directories(dir.path(), 300);
	assert_eq!(store.mark_new_directories().expect("first pass"), 300);
	let accounts_path = dir.path().join("accounts.toml");
	let _held = FileLock::acquire(&lock_path(&accounts_path)).expect("hold the lock");
	assert_eq!(
		store
			.mark_new_directories()
			.expect("pass under a held lock"),
		0
	);
}

#[test]
fn a_link_to_another_accounts_folder_is_not_marked() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path(), &[]);
	store.add(dynamic("alice")).expect("add alice");
	make_directory(dir.path(), "alice");
	assert_eq!(store.mark_new_directories().expect("first pass"), 1);
	let alice_marker = std::fs::read(dir.path().join("accounts/alice/account.id")).expect("marker");
	store.add(dynamic("bob")).expect("add bob");
	std::os::unix::fs::symlink(
		dir.path().join("accounts/alice"),
		dir.path().join("accounts/bob"),
	)
	.expect("link bob to alice");
	assert_eq!(store.mark_new_directories().expect("pass"), 0);
	assert_eq!(
		std::fs::read(dir.path().join("accounts/alice/account.id")).expect("marker"),
		alice_marker
	);
}

#[test]
fn a_directory_of_a_removed_name_gets_no_marker() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path(), &[]);
	store.add(dynamic("bob")).expect("add bob");
	make_directory(dir.path(), "bob");
	store.remove("bob").expect("remove bob");
	assert_eq!(store.mark_new_directories().expect("pass"), 0);
	assert_eq!(marker_or_none(dir.path(), "bob"), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_foreign_marker_appearing_during_the_pass_is_kept() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, _) = bob_with_a_new_directory(dir.path());
	let store = Arc::new(store);
	let mut paused = crate::pause::hold(
		"account_markers_between_the_readings",
		&dir.path().to_string_lossy(),
	);
	let pass = Arc::clone(&store);
	let call = std::thread::spawn(move || pass.mark_new_directories());
	assert!(paused.reached().await, "the pass reached the pause");
	let other = format!("{}\n", AccountId::new());
	write_marker(dir.path(), "bob", &other);
	drop(paused);
	assert_eq!(call.join().expect("joined").expect("pass"), 0);
	assert_eq!(marker_or_none(dir.path(), "bob"), Some(other));
}

#[test]
fn a_damaged_external_registry_does_not_stop_the_local_accounts() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = open(dir.path(), &[]);
	let external_path = registry_file::external_path(dir.path());
	let mut external = Registry::load(&external_path).expect("external registry");
	external.insert(AccountId::new(), "dave", Source::Sql, &registry_file::now());
	external
		.save(&external_path)
		.expect("save external registry");
	make_directory(dir.path(), "dave");
	std::fs::write(&external_path, "not = [ valid toml").expect("damage the file");
	store.add(dynamic("alice")).expect("add alice");
	make_directory(dir.path(), "alice");
	assert_eq!(store.mark_new_directories().expect("pass"), 1);
	assert!(marker_or_none(dir.path(), "alice").is_some());
	assert_eq!(marker_or_none(dir.path(), "dave"), None);
}
