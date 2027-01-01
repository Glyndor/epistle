//! The account folders move only while this start has the store to itself, and
//! a start never keeps the store to itself for longer than that.

use super::super::super::store_lease::StoreLease;
use super::super::*;
use crate::storage::lock::FileLock;
use crate::util::blocking::runtime_goes_on;
use std::path::Path;
use std::time::Duration;

/// One account with a folder under its name, and one metrics listener.
fn with_one_folder(dir: &Path, port: u16) -> Config {
	let data = dir.join("data");
	std::fs::create_dir_all(data.join("accounts/alice/new")).expect("inbox");
	std::fs::write(data.join("accounts/alice/new/1.eml"), "mail").expect("message");
	let hash =
		crate::smtp::auth::hash_password(crate::test_support::fixtures::password()).expect("hash");
	toml::from_str(&format!(
		"hostname = 'mail.example.org'\ndata_dir = '{}'\ndomains = ['example.org']\n\
		 [[accounts]]\nname = 'alice'\naddresses = ['alice@example.org']\npassword_hash = '{hash}'\n\
		 [[listeners]]\nkind = 'metrics'\naddr = '127.0.0.1'\nport = {port}\n",
		data.display(),
	))
	.expect("config")
}

async fn started(config: Config, port: u16) -> tokio::task::JoinHandle<std::io::Result<()>> {
	let mut server = tokio::spawn(super::super::super::serve(
		config,
		ServeRole::Mail,
		None,
		None,
	));
	super::answered(port, &mut server).await;
	server
}

fn is_link(path: &Path) -> bool {
	std::fs::symlink_metadata(path)
		.expect("account folder")
		.file_type()
		.is_symlink()
}

#[tokio::test]
async fn a_start_beside_another_holder_of_the_store_moves_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let port = crate::test_support::fixtures::free_port();
	let config = with_one_folder(dir.path(), port);
	let data = dir.path().join("data");
	let _other = FileLock::store_shared(&data).expect("the other server");

	let server = started(config, port).await;

	assert!(!is_link(&data.join("accounts/alice")), "moved under it");
	assert!(data.join("accounts/alice/new/1.eml").is_file());
	drop(_other);
	assert!(FileLock::store_exclusive(&data).is_err(), "no lease held");
	server.abort();
}

#[tokio::test]
async fn a_start_alone_moves_the_folders_and_then_shares_the_store() {
	let dir = tempfile::tempdir().expect("tempdir");
	let port = crate::test_support::fixtures::free_port();
	let config = with_one_folder(dir.path(), port);
	let data = dir.path().join("data");

	let server = started(config, port).await;

	assert!(is_link(&data.join("accounts/alice")));
	assert!(data.join("accounts/alice/new/1.eml").is_file());
	drop(FileLock::store_shared(&data).expect("a command beside the server"));
	assert!(FileLock::store_exclusive(&data).is_err(), "no lease held");
	server.abort();
}

#[test]
fn a_backup_runs_beside_a_starting_server() {
	let dir = tempfile::tempdir().expect("tempdir");
	// What `serve` holds from its first line until the folders are settled.
	let _starting = super::super::super::store_lease::StoreLease::take(dir.path()).expect("lease");

	FileLock::store_shared(dir.path()).expect("the lease a backup takes");
}

#[tokio::test]
async fn a_second_server_starts_beside_a_starting_server() {
	let dir = tempfile::tempdir().expect("tempdir");
	let port = crate::test_support::fixtures::free_port();
	let config = with_one_folder(dir.path(), port);
	let data = dir.path().join("data");
	let _starting = super::super::super::store_lease::StoreLease::take(&data).expect("the first");

	let second = started(config, port).await;

	assert!(!is_link(&data.join("accounts/alice")), "moved under it");
	second.abort();
}

/// A store that holds `alice` under an identifier, with her folder under the
/// name when `by_name`.
fn alice_store(data: &Path, by_name: bool) -> crate::directory_store::AccountStore {
	let store = crate::directory_store::AccountStore::open(
		data,
		vec!["example.org".to_string()],
		std::collections::HashMap::new(),
		Vec::new(),
	)
	.expect("store");
	store
		.add(crate::directory_store::DynamicAccount {
			name: "alice".to_string(),
			addresses: vec!["alice@example.org".to_string()],
			password_hash: "$argon2id$placeholder".to_string(),
			..crate::directory_store::DynamicAccount::default()
		})
		.expect("add");
	let folder = data.join("accounts/alice");
	if by_name {
		let _ = std::fs::remove_file(&folder);
		std::fs::create_dir_all(folder.join("new")).expect("folder by name");
	}
	store
}

fn held_id(store: &crate::directory_store::AccountStore) -> String {
	store.accounts_with_ids()[0].1.to_string()
}

/// Returns the identifier before, the one written, and the one held once the
/// lease settled beside another holder of the store, with another identifier
/// written for alice afterwards.
async fn settled_beside_another(by_name: bool) -> [String; 3] {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().canonicalize().expect("canonical");
	let store = alice_store(&data, by_name);
	let held = held_id;
	let before = held(&store);
	let store = std::sync::Arc::new(store);
	let _other = FileLock::store_shared(&data).expect("status running");
	let lease = StoreLease::take(&data).expect("lease");
	let written = crate::directory_store::AccountId::new().to_string();
	let file = data.join("accounts.toml");
	let text = std::fs::read_to_string(&file).expect("accounts");
	std::fs::write(&file, text.replace(&before, &written)).expect("rewritten");

	lease.settle(&data, &store).await.expect("settle");

	drop(_other);
	assert!(FileLock::store_exclusive(&data).is_err(), "no lease held");
	[before, written, held(&store)]
}

#[tokio::test]
async fn what_was_rewritten_while_no_lease_was_held_is_read_again() {
	let [before, written, held] = settled_beside_another(true).await;

	assert_ne!(before, written);
	assert_eq!(held, written);
}

#[tokio::test]
async fn with_nothing_to_move_the_lease_is_not_touched() {
	let [before, _, held] = settled_beside_another(false).await;

	// Nothing was read again, so the store was never asked for alone.
	assert_eq!(held, before);
}

/// alice is removed and added again through another store on the same directory,
/// so she has a new identifier. Her mail, delivered by name before the settle, is
/// moved under the new identifier, and it is read by name afterwards.
#[tokio::test]
async fn mail_delivered_by_name_moves_under_the_recreated_account() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().canonicalize().expect("canonical");
	let store = std::sync::Arc::new(alice_store(&data, true));
	let before = held_id(&store);
	let other = crate::directory_store::AccountStore::open(
		&data,
		vec!["example.org".to_string()],
		std::collections::HashMap::new(),
		Vec::new(),
	)
	.expect("other store");
	other.remove("alice").expect("remove");
	other
		.add(crate::directory_store::DynamicAccount {
			name: "alice".to_string(),
			addresses: vec!["alice@example.org".to_string()],
			password_hash: "$argon2id$placeholder".to_string(),
			..crate::directory_store::DynamicAccount::default()
		})
		.expect("add again");
	let after = held_id(&other);
	assert_ne!(before, after);
	std::fs::create_dir_all(data.join("accounts/alice/new")).expect("mailbox by name");
	std::fs::write(data.join("accounts/alice/new/1.eml"), "mail").expect("mail");

	let lease = StoreLease::take(&data).expect("lease");
	lease.settle(&data, &store).await.expect("settle");

	assert_eq!(held_id(&store), after);
	assert!(
		data.join("accounts/by-id")
			.join(&after)
			.join("new/1.eml")
			.is_file()
	);
	assert!(
		!data
			.join("accounts/by-id")
			.join(&before)
			.join("new/1.eml")
			.exists()
	);
	let read = std::fs::read_to_string(data.join("accounts/alice/new/1.eml")).expect("by name");
	assert_eq!(read, "mail");
}

#[tokio::test]
async fn a_rewrite_that_is_not_toml_while_no_lease_was_held_fails_the_settle() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().canonicalize().expect("canonical");
	let store = std::sync::Arc::new(alice_store(&data, true));
	let before = held_id(&store);
	// Another holder keeps the store shared, so the conversion is refused and
	// the settle gives its lease up before it reads the accounts again.
	let other = FileLock::store_shared(&data).expect("other");
	let lease = StoreLease::take(&data).expect("lease");
	std::fs::write(data.join("accounts.toml"), "[[accounts\nname = ").expect("rewritten");

	let error = lease
		.settle(&data, &store)
		.await
		.expect_err("a settle that reads no accounts");

	assert_eq!(
		held_id(&store),
		before,
		"read on with the accounts read before"
	);
	assert!(error.to_string().contains("accounts.toml"), "{error}");
	assert!(!is_link(&data.join("accounts/alice")), "moved under it");
	assert!(data.join("accounts/alice/new").is_dir(), "folder gone");
	drop(lease);
	drop(other);
	drop(FileLock::store_exclusive(&data).expect("no lease held"));
}

/// Whether the kernel lists an exclusive flock on the inode `inode`, read from
/// `/proc/locks`. Only reads the table: it takes no lock of its own.
#[cfg(target_os = "linux")]
fn exclusive_on_inode(inode: u64) -> bool {
	let Ok(locks) = std::fs::read_to_string("/proc/locks") else {
		return false;
	};
	let inode = inode.to_string();
	// Fields: id, FLOCK, ADVISORY, WRITE, pid, major:minor:inode, start, end.
	locks.lines().any(|line| {
		let fields: Vec<&str> = line.split_whitespace().collect();
		fields.len() >= 6
			&& fields[1] == "FLOCK"
			&& fields[3] == "WRITE"
			&& fields[5].rsplit(':').next() == Some(inode.as_str())
	})
}

/// Returns once `task` has finished or the store lock of `data` is held
/// exclusively by someone, checked every millisecond. Panics after 10 seconds.
#[cfg(target_os = "linux")]
async fn until_exclusive_or_done<T>(data: &Path, task: &tokio::task::JoinHandle<T>) {
	use std::os::unix::fs::MetadataExt;
	let inode = std::fs::metadata(data.join(".store.lock"))
		.expect("the store lock file")
		.ino();
	let deadline = std::time::Instant::now() + Duration::from_secs(10);
	while !task.is_finished() && !exclusive_on_inode(inode) {
		assert!(
			std::time::Instant::now() < deadline,
			"the first start neither held the store exclusively nor finished within 10 seconds"
		);
		tokio::time::sleep(Duration::from_millis(1)).await;
	}
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn two_starts_at_once_move_the_folders_and_the_second_shares_the_store() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().canonicalize().expect("canonical");
	let first_store = std::sync::Arc::new(alice_store(&data, true));
	let second_store = std::sync::Arc::new(
		crate::directory_store::AccountStore::open(
			&data,
			vec!["example.org".to_string()],
			std::collections::HashMap::new(),
			Vec::new(),
		)
		.expect("second store"),
	);
	let lease = StoreLease::take(&data).expect("the first start");
	let first_data = data.clone();
	let first_pass = first_store.clone();
	let first = tokio::spawn(async move { lease.settle(&first_data, &first_pass).await });
	// The second start begins once the first holds the store exclusively for its
	// folder pass, or once its settle has finished. If the second start meets the
	// exclusive lock it waits for it; if it comes after the settle it finds the
	// moved folders. Both cases keep the assertions below.
	until_exclusive_or_done(&data, &first).await;
	let second_data = data.clone();
	let second = tokio::task::spawn_blocking(move || StoreLease::take(&second_data));
	first.await.expect("joined").expect("the first settles");
	let second_lease = second.await.expect("joined").expect("the second start");
	second_lease
		.settle(&data, &second_store)
		.await
		.expect("the second settles");

	assert!(is_link(&data.join("accounts/alice")), "folder moved");
	assert!(
		data.join("accounts/by-id")
			.join(held_id(&first_store))
			.is_dir(),
		"moved under its identifier"
	);
	assert_eq!(held_id(&first_store), held_id(&second_store));
	assert!(FileLock::store_exclusive(&data).is_err(), "a lease held");
	drop(second_lease);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn the_second_reading_waits_for_the_accounts_lock_beside_the_runtime() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().canonicalize().expect("canonical");
	let store = std::sync::Arc::new(alice_store(&data, true));
	// Another holder keeps the store shared, so the lease is refused its
	// exclusive conversion and the settle goes on to read the identifiers again.
	let _other = FileLock::store_shared(&data).expect("other");
	let accounts_lock = crate::storage::locked::lock_path(&data.join("accounts.toml"));
	let held = FileLock::try_acquire(&accounts_lock)
		.expect("the lock file")
		.expect("held");
	let lease = StoreLease::take(&data).expect("lease");
	let settle = tokio::spawn(async move { lease.settle(&data, &store).await });

	assert!(runtime_goes_on(), "the runtime was stopped by the reading");
	assert!(!settle.is_finished(), "the reading did not wait");
	drop(held);
	settle
		.await
		.expect("joined")
		.expect("the settle ends once it is free");
}

#[test]
fn a_command_other_than_serve_fails_at_once_beside_an_exclusive_holder() {
	let dir = tempfile::tempdir().expect("tempdir");
	let _holder = FileLock::store_exclusive(dir.path()).expect("holder");

	let began = std::time::Instant::now();
	let error = FileLock::store_shared(dir.path()).expect_err("store in use");

	assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
	assert!(began.elapsed() < Duration::from_secs(1), "waited");
}

#[test]
fn a_start_takes_the_store_once_the_exclusive_holder_lets_go() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().to_path_buf();
	let holder = FileLock::store_exclusive(&data).expect("holder");
	let releaser = std::thread::spawn(move || {
		std::thread::sleep(Duration::from_millis(200));
		drop(holder);
	});

	let began = std::time::Instant::now();
	let lease = StoreLease::take(&data).expect("taken once the holder lets go");
	let took = began.elapsed();

	releaser.join().expect("releaser");
	assert!(
		took < crate::storage::lock::LOCK_WAIT + Duration::from_secs(5),
		"waited out the whole wait"
	);
	assert!(
		FileLock::store_exclusive(&data).is_err(),
		"the lease is not shared"
	);
	drop(lease);
}

#[test]
fn a_start_gives_up_with_store_in_use_when_the_holder_never_lets_go() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().to_path_buf();
	let _holder = FileLock::store_exclusive(&data).expect("holder");
	let wait = crate::storage::lock::LOCK_WAIT + Duration::from_secs(5);

	let began = std::time::Instant::now();
	let error = match StoreLease::take(&data) {
		Ok(_) => panic!("a lease beside an exclusive holder"),
		Err(error) => error,
	};

	assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
	assert!(error.to_string().contains("store is in use"), "{error}");
	assert!(began.elapsed() >= wait, "gave up before the wait ended");
}

#[test]
fn three_starts_at_once_share_the_store_and_the_exclusive_try_waits_for_all_of_them() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().to_path_buf();
	let holder = FileLock::store_exclusive(&data).expect("holder");
	let starts: Vec<_> = (0..3)
		.map(|_| {
			let data = data.clone();
			std::thread::spawn(move || StoreLease::take(&data))
		})
		.collect();
	// Whether the starts meet the exclusive holder or not, each ends with a
	// shared lease once the holder lets go.
	drop(holder);
	let mut leases = Vec::new();
	for start in starts {
		leases.push(start.join().expect("joined").expect("a start"));
	}

	assert!(FileLock::store_exclusive(&data).is_err(), "a lease is held");
	drop(leases.pop());
	drop(leases.pop());
	assert!(
		FileLock::store_exclusive(&data).is_err(),
		"one lease is still held"
	);
	drop(leases.pop());
	drop(FileLock::store_exclusive(&data).expect("all leases dropped"));
}

/// A start dropped while its folder move waits for the admission lock of an
/// account keeps the store held until the move ends.
#[cfg(target_os = "linux")]
#[expect(
	clippy::await_holding_lock,
	reason = "the move waits for this lock on another thread while the test looks at the store"
)]
#[tokio::test(flavor = "multi_thread")]
async fn a_dropped_start_keeps_the_store_while_its_move_waits() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().canonicalize().expect("canonical");
	let store = std::sync::Arc::new(alice_store(&data, true));
	let lease = StoreLease::take(&data).expect("lease");
	// The move of alice waits for her admission lock, which the test holds.
	let admission = crate::smtp::quota::delivery_lock_for(&data, "alice");
	let held = admission.lock().expect("admission");
	let waits = crate::storage::lock::reached::watch(
		&crate::smtp::quota::admission_wait::watch_key(&admission),
	);
	let start_data = data.clone();
	let start = tokio::spawn(async move { lease.settle(&start_data, &store).await });
	until_exclusive_or_done(&data, &start).await;
	let deadline = std::time::Instant::now() + Duration::from_secs(10);
	while waits.available_permits() == 0 {
		assert!(
			std::time::Instant::now() < deadline,
			"the move did not reach the admission lock"
		);
		tokio::time::sleep(Duration::from_millis(1)).await;
	}

	start.abort();
	assert!(
		start
			.await
			.expect_err("the start is dropped")
			.is_cancelled()
	);

	let refused = FileLock::store_exclusive(&data).expect_err("the move holds the store");
	assert!(refused.to_string().contains("store is in use"), "{refused}");
	drop(held);
	let deadline = std::time::Instant::now() + Duration::from_secs(10);
	while FileLock::store_exclusive(&data).is_err() {
		assert!(
			std::time::Instant::now() < deadline,
			"the move did not end within 10 seconds"
		);
		tokio::time::sleep(Duration::from_millis(1)).await;
	}
	assert!(is_link(&data.join("accounts/alice")), "alice was not moved");
}
