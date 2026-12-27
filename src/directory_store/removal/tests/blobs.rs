//! The blobs an account owns are deleted from the store that holds them: its
//! partition, and the blobs of the shared pool older versions wrote whose
//! `.owner` names it, in the flat and the sharded layout, with their
//! sidecars. Another account's blobs, and blobs no one is recorded as owning,
//! stay. A store that fails to delete stops the removal.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;

use uuid::Uuid;

use super::base::{seed, store_and_spool};
use super::*;
use crate::api::jmap::blob_path;
use crate::storage::{BlobAccount, BlobBackend, BlobError, FsBackend};

type Wait<'a, T> = Pin<Box<dyn Future<Output = Result<T, BlobError>> + Send + 'a>>;

/// Write a payload of the shared pool, with the sidecars a recorded owner
/// has: sharded, or flat as the oldest versions wrote it.
fn shared(dir: &Path, owner: Option<&str>, flat: bool) -> Uuid {
	let id = Uuid::now_v7();
	let payload: PathBuf = if flat {
		blob_path::blob_root(dir).join(id.to_string())
	} else {
		blob_path::write_path(dir, id, "")
	};
	std::fs::create_dir_all(payload.parent().expect("parent")).expect("mkdir");
	std::fs::write(&payload, b"shared payload").expect("payload");
	std::fs::write(sidecar(&payload, ".type"), b"text/plain").expect("type");
	if let Some(owner) = owner {
		std::fs::write(sidecar(&payload, ".owner"), owner).expect("owner");
	}
	id
}

fn sidecar(payload: &Path, suffix: &str) -> PathBuf {
	let mut name = payload.as_os_str().to_owned();
	name.push(suffix);
	PathBuf::from(name)
}

/// Write a payload in the partition of `account`, with its sidecars.
fn partitioned(dir: &Path, account: &str) -> Uuid {
	let id = Uuid::now_v7();
	let partition = BlobAccount::new(account).expect("account");
	let payload = blob_path::account_path(dir, &partition, id, "").expect("path");
	std::fs::create_dir_all(payload.parent().expect("parent")).expect("mkdir");
	std::fs::write(&payload, b"payload").expect("payload");
	std::fs::write(sidecar(&payload, ".owner"), account).expect("owner");
	id
}

/// The same, in the partition of the account that holds `id`: the partition
/// records the identifier of the account it belongs to.
fn partitioned_with_id(dir: &Path, account: &str, id: crate::directory_store::AccountId) -> Uuid {
	let blob = Uuid::now_v7();
	let partition = BlobAccount::new_with_id(account, Some(id)).expect("account");
	let payload = blob_path::account_path(dir, &partition, blob, "").expect("path");
	std::fs::create_dir_all(payload.parent().expect("parent")).expect("mkdir");
	std::fs::write(&payload, b"payload").expect("payload");
	std::fs::write(sidecar(&payload, ".owner"), account).expect("owner");
	let partition_dir = blob_path::account_dir(dir, &partition).expect("partition");
	std::fs::write(partition_dir.join("account.id"), format!("{id}\n")).expect("marker");
	blob
}

async fn readable(dir: &Path, account: &str, id: Uuid) -> bool {
	let backend = FsBackend::new(dir.to_path_buf());
	let account = BlobAccount::new(account).expect("account");
	backend.get(&account, id, "").await.expect("get").is_some()
}

/// Whether the blob is readable by the account that holds `id` under the
/// name `account`.
async fn readable_with_id(
	dir: &Path,
	account: &str,
	id: crate::directory_store::AccountId,
	blob: Uuid,
) -> bool {
	let backend = FsBackend::new(dir.to_path_buf());
	let account = BlobAccount::new_with_id(account, Some(id)).expect("account");
	backend
		.get(&account, blob, "")
		.await
		.expect("get")
		.is_some()
}

#[tokio::test]
async fn every_blob_of_the_account_goes_and_the_others_stay() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, spool) = store_and_spool(dir.path());
	seed(dir.path(), &store, &spool, "dora");
	let own = partitioned(dir.path(), "dora");
	let older_sharded = shared(dir.path(), Some("dora"), false);
	let older_flat = shared(dir.path(), Some("dora"), true);
	let erin = partitioned(dir.path(), "erin");
	let erin_shared = shared(dir.path(), Some("erin"), false);
	let unowned = shared(dir.path(), None, false);

	remove_account(&store, &spool, dir.path(), "dora", QueuePolicy::Drain, None)
		.await
		.expect("remove");

	// A new account with the name finds none of what the first one stored.
	seed(dir.path(), &store, &spool, "dora");
	for id in [own, older_sharded, older_flat] {
		assert!(!readable(dir.path(), "dora", id).await, "{id} is gone");
	}
	assert!(!blob_path::write_path(dir.path(), older_sharded, ".owner").exists());
	assert!(!blob_path::write_path(dir.path(), older_sharded, ".type").exists());
	assert!(
		!blob_path::blob_root(dir.path())
			.join(older_flat.to_string())
			.exists()
	);
	assert!(
		readable(dir.path(), "erin", erin).await,
		"another account's partition"
	);
	assert!(
		blob_path::write_path(dir.path(), erin_shared, "").exists(),
		"another account's shared blob"
	);
	assert!(
		blob_path::write_path(dir.path(), unowned, "").exists(),
		"a blob nobody is recorded as owning is not the account's to delete"
	);
}

/// The usage ledger of a remote store goes with the account, and the ledger
/// of another account stays.
#[tokio::test]
async fn the_usage_ledger_of_a_removed_account_goes_and_the_others_stay() {
	use crate::storage::blob_usage::{known_bytes, record};

	let dir = tempfile::tempdir().expect("tempdir");
	let (store, spool) = store_and_spool(dir.path());
	seed(dir.path(), &store, &spool, "dora");
	let partition = |name: &str| BlobAccount::new(name).expect("account");
	for name in ["dora", "erin"] {
		record(dir.path(), &partition(name), Uuid::now_v7(), 40).expect("record");
	}

	remove_account(&store, &spool, dir.path(), "dora", QueuePolicy::Drain, None)
		.await
		.expect("remove");

	assert_eq!(known_bytes(dir.path(), &partition("dora")), 0);
	assert_eq!(known_bytes(dir.path(), &partition("erin")), 40);
}

/// A blob store that cannot delete.
struct Refusing;

impl BlobBackend for Refusing {
	fn get(&self, _: &BlobAccount, _: Uuid, _: &str) -> Wait<'_, Option<Vec<u8>>> {
		Box::pin(async { Ok(None) })
	}

	fn put(&self, _: &BlobAccount, _: Uuid, _: &str, _: &[u8]) -> Wait<'_, ()> {
		Box::pin(async { Ok(()) })
	}

	fn delete(&self, _: &BlobAccount, _: Uuid, _: &str) -> Wait<'_, ()> {
		Box::pin(async { Ok(()) })
	}

	fn list(&self) -> Wait<'_, Vec<Uuid>> {
		Box::pin(async { Ok(Vec::new()) })
	}

	fn purge_account(&self, _: &BlobAccount) -> Wait<'_, u64> {
		Box::pin(async { Err(BlobError::Remote("the bucket does not answer".to_string())) })
	}
}

#[tokio::test]
async fn a_blob_store_that_fails_stops_the_removal_with_the_mailbox_in_place() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, spool) = store_and_spool(dir.path());
	seed(dir.path(), &store, &spool, "dora");

	let result = remove_account_on(
		&store,
		&spool,
		dir.path(),
		"dora",
		QueuePolicy::Drain,
		None,
		&Refusing,
		|_| true,
	)
	.await;

	assert!(matches!(result, Err(StoreError::Io(_))), "{result:?}");
	assert!(store.dynamic_account("dora").is_some());
	assert!(dir.path().join("accounts/dora/new/first.eml").exists());
}

#[tokio::test]
async fn a_blob_store_that_cannot_walk_its_pool_is_not_an_empty_one() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, spool) = store_and_spool(dir.path());
	seed(dir.path(), &store, &spool, "dora");
	// A file where the pool's folder should be: it cannot be listed.
	std::fs::write(dir.path().join("blobs"), b"not a folder").expect("write");

	let result = remove_account(&store, &spool, dir.path(), "dora", QueuePolicy::Drain, None).await;

	assert!(matches!(result, Err(StoreError::Io(_))), "{result:?}");
	assert!(store.dynamic_account("dora").is_some());
}

/// A blob store that answers nothing: it cannot be listed, and it counts the
/// purges it is asked for.
struct Unreachable {
	purges: std::sync::atomic::AtomicUsize,
}

impl BlobBackend for Unreachable {
	fn get(&self, _: &BlobAccount, _: Uuid, _: &str) -> Wait<'_, Option<Vec<u8>>> {
		Box::pin(async { Ok(None) })
	}

	fn put(&self, _: &BlobAccount, _: Uuid, _: &str, _: &[u8]) -> Wait<'_, ()> {
		Box::pin(async { Ok(()) })
	}

	fn delete(&self, _: &BlobAccount, _: Uuid, _: &str) -> Wait<'_, ()> {
		Box::pin(async { Ok(()) })
	}

	fn list(&self) -> Wait<'_, Vec<Uuid>> {
		Box::pin(async { Err(BlobError::Auth) })
	}

	fn check_usable(&self) -> Wait<'_, ()> {
		Box::pin(async { Err(BlobError::Auth) })
	}

	fn purge_account(&self, _: &BlobAccount) -> Wait<'_, u64> {
		self.purges
			.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
		Box::pin(async { Ok(0) })
	}
}

#[tokio::test]
async fn a_blob_store_that_cannot_be_listed_stops_the_removal_before_anything_is_destroyed() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, spool) = store_and_spool(dir.path());
	seed(dir.path(), &store, &spool, "dora");
	let blobs = Unreachable {
		purges: std::sync::atomic::AtomicUsize::new(0),
	};

	let result = remove_account_on(
		&store,
		&spool,
		dir.path(),
		"dora",
		QueuePolicy::Drain,
		None,
		&blobs,
		|_| true,
	)
	.await;

	assert!(matches!(result, Err(StoreError::Io(_))), "{result:?}");
	assert!(store.dynamic_account("dora").is_some());
	assert_eq!(store.list_masked("dora").len(), 1, "masked address stays");
	let app_passwords =
		crate::directory_store::AppPasswordStore::open(dir.path()).expect("open app passwords");
	assert_eq!(app_passwords.list().len(), 1, "app password stays");
	assert!(dir.path().join("accounts/dora/new/first.eml").exists());
	assert_eq!(blobs.purges.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_blob_of_an_account_is_not_readable_by_the_account_that_takes_its_name() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, spool) = store_and_spool(dir.path());
	seed(dir.path(), &store, &spool, "dora");
	let id = store.account_id("dora").expect("identifier");
	let own = partitioned_with_id(dir.path(), "dora", id);

	remove_account(&store, &spool, dir.path(), "dora", QueuePolicy::Drain, None)
		.await
		.expect("remove");

	// The account that takes the name holds another identifier.
	seed(dir.path(), &store, &spool, "dora");
	let other = store.account_id("dora").expect("identifier");
	assert_ne!(other, id, "the name was given to another account");
	assert!(
		!readable_with_id(dir.path(), "dora", other, own).await,
		"the blob of the removed account is not read by the new one"
	);
}

#[tokio::test]
async fn a_partition_of_another_account_is_neither_read_nor_written() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, spool) = store_and_spool(dir.path());
	seed(dir.path(), &store, &spool, "dora");
	let id = store.account_id("dora").expect("identifier");
	let own = partitioned_with_id(dir.path(), "dora", id);
	let other = crate::directory_store::AccountId::new();

	// The account that holds another identifier does not read the partition.
	assert!(
		!readable_with_id(dir.path(), "dora", other, own).await,
		"the partition of another account is not read"
	);

	// And nothing is written into it.
	let backend = FsBackend::new(dir.path().to_path_buf());
	let partition = BlobAccount::new_with_id("dora", Some(other)).expect("account");
	let written = backend.put(&partition, Uuid::now_v7(), "", b"mine").await;
	assert!(
		written.is_err(),
		"the partition of another account is not written"
	);

	// The account that holds the partition reads and writes it.
	assert!(readable_with_id(dir.path(), "dora", id, own).await);
}
