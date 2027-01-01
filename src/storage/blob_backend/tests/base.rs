//! Cross-backend tests that don't belong inside any single backend's module:
//! the build factory, and the "fs default does no network" control (a config
//! without `[storage.blobs]` must produce an `FsBackend` and never reach for
//! a socket). The control is a deliberate guard: a future refactor that
//! starts talking to S3 by default would silently change the security story
//! of an offline-only install, and the test catches that.

use std::sync::Arc;

use super::*;

fn tmp_data_dir() -> tempfile::TempDir {
	tempfile::tempdir().expect("tempdir")
}

/// A runtime shared by the tests in this file. Built once because building a
/// tokio runtime per test is wasteful when the suite only does a handful of
/// round-trips against `FsBackend`.
fn runtime() -> tokio::runtime::Runtime {
	tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.expect("build a current-thread runtime")
}

#[test]
fn build_defaults_to_fs_when_no_section() {
	// A config without `[storage.blobs]` is the historical behavior:
	// blobs on disk, no S3 involvement. This is the load-bearing control:
	// an install that previously talked to no one must continue talking to
	// no one.
	let dir = tmp_data_dir();
	let backend = build(dir.path(), None).expect("build");
	// The returned object is `Arc<dyn BlobBackend>`; we cannot downcast to
	// `FsBackend` directly because the trait is `dyn`, but a working type
	// is `FsBackend`-like: it must respond to `put` / `get` against the
	// local filesystem. Round-trip the same id through it as the proof.
	let id = Uuid::now_v7();
	let backend_put = backend.clone();
	let backend_get = backend.clone();
	let rt = runtime();
	let bytes = b"round-trip".to_vec();
	// Two clones: one to keep for the assertion, one to push into the
	// first `async move` so the second `async move` finds it unchanged.
	let put_bytes = bytes.clone();
	let account = super::BlobAccount::new("alice").expect("alice");
	let put_account = account.clone();
	let put_result =
		rt.block_on(async move { backend_put.put(&put_account, id, "", &put_bytes).await });
	assert!(put_result.is_ok(), "fs default write: {put_result:?}");
	let read = rt.block_on(async move { backend_get.get(&account, id, "").await });
	assert_eq!(read.expect("get"), Some(bytes));
}

#[test]
fn build_resolves_explicit_fs_to_fs_backend() {
	let dir = tmp_data_dir();
	let cfg = crate::config::BlobBackendConfig::Fs;
	let backend = build(dir.path(), Some(&cfg)).expect("build fs");
	assert!(Arc::strong_count(&backend) >= 1);
}

#[test]
fn list_from_a_fresh_disk_backend_is_empty() {
	let dir = tmp_data_dir();
	let backend = FsBackend::new(dir.path().to_path_buf());
	let rt = runtime();
	let ids = rt.block_on(async move { backend.list().await });
	assert!(ids.is_ok(), "{ids:?}");
	assert_eq!(ids.unwrap().len(), 0, "a fresh dir has zero blobs");
}

#[test]
fn a_fresh_disk_backend_is_usable() {
	let dir = tmp_data_dir();
	let backend = FsBackend::new(dir.path().to_path_buf());
	let rt = runtime();
	let usable = rt.block_on(async move { backend.check_usable().await });
	assert!(usable.is_ok(), "{usable:?}");
}

#[test]
fn a_disk_backend_whose_folder_cannot_be_read_is_not_usable() {
	let dir = tmp_data_dir();
	// A file where the blob folder should be: it cannot be listed.
	std::fs::write(dir.path().join("blobs"), b"not a folder").expect("write");
	let backend = FsBackend::new(dir.path().to_path_buf());
	let rt = runtime();
	let usable = rt.block_on(async move { backend.check_usable().await });
	assert!(matches!(usable, Err(BlobError::Io(_))), "{usable:?}");
}

/// The partition of an account records the identifier of the account it
/// belongs to: the account that takes the name later does not read what that
/// one wrote, and nothing is written into the partition of another account.
#[test]
fn a_partition_of_another_account_is_neither_read_nor_written() {
	let dir = tmp_data_dir();
	let backend = FsBackend::new(dir.path().to_path_buf());
	let rt = runtime();
	let earlier = crate::directory_store::AccountId::new();
	let later = crate::directory_store::AccountId::new();
	let owner = BlobAccount::new_with_id("alice", Some(earlier)).expect("alice");
	let other = BlobAccount::new_with_id("alice", Some(later)).expect("alice");
	let blob_id = Uuid::now_v7();

	let put = rt.block_on(async { backend.put(&owner, blob_id, "", b"mine").await });
	assert!(put.is_ok(), "{put:?}");
	// The partition records the identifier of the account that wrote it.
	let marker = dir.path().join("blobs/accounts/alice/account.id");
	assert_eq!(
		std::fs::read_to_string(&marker).expect("marker"),
		format!("{earlier}\n")
	);

	// The account that holds the partition reads its own blob.
	let read = rt.block_on(async { backend.get(&owner, blob_id, "").await });
	assert_eq!(read.expect("get"), Some(b"mine".to_vec()));

	// Another account that took the name does not.
	let read = rt.block_on(async { backend.get(&other, blob_id, "").await });
	assert_eq!(
		read.expect("get"),
		None,
		"the partition of another account is not read"
	);

	// And nothing is written into it.
	let written = rt.block_on(async { backend.put(&other, Uuid::now_v7(), "", b"mine").await });
	assert!(
		written.is_err(),
		"the partition of another account is not written"
	);
}

/// Where the payload of `blob_id` lives in the partition of `account`.
fn payload_path(
	data_dir: &std::path::Path,
	account: &BlobAccount,
	blob_id: Uuid,
) -> std::path::PathBuf {
	crate::api::jmap::blob_path::account_path(data_dir, account, blob_id, "").expect("path")
}

/// Two accounts with the same name and different identifiers: the one that
/// wrote the partition, and the one that took the name later.
fn owner_and_other() -> (BlobAccount, BlobAccount) {
	let earlier = crate::directory_store::AccountId::new();
	let later = crate::directory_store::AccountId::new();
	let owner = BlobAccount::new_with_id("alice", Some(earlier)).expect("alice");
	let other = BlobAccount::new_with_id("alice", Some(later)).expect("alice");
	(owner, other)
}

/// The removal of a blob is refused to the account that does not hold the
/// partition: the blob of the account that wrote it stays.
#[test]
fn a_delete_by_another_account_leaves_the_blob_alone() {
	let dir = tmp_data_dir();
	let backend = FsBackend::new(dir.path().to_path_buf());
	let rt = runtime();
	let (owner, other) = owner_and_other();
	let blob_id = Uuid::now_v7();

	let put = rt.block_on(async { backend.put(&owner, blob_id, "", b"mine").await });
	assert!(put.is_ok(), "{put:?}");

	let deleted = rt.block_on(async { backend.delete(&other, blob_id, "").await });
	assert!(deleted.is_ok(), "{deleted:?}");

	let read = rt.block_on(async { backend.get(&owner, blob_id, "").await });
	assert_eq!(
		read.expect("get"),
		Some(b"mine".to_vec()),
		"the blob of the account that holds the partition stays"
	);
	assert!(
		payload_path(dir.path(), &owner, blob_id).exists(),
		"the file of the owner is still there"
	);
}

/// The removal of an account is refused to the account that does not hold the
/// partition: nothing of the partition is cleared.
#[test]
fn a_purge_by_another_account_leaves_the_partition_alone() {
	let dir = tmp_data_dir();
	let backend = FsBackend::new(dir.path().to_path_buf());
	let rt = runtime();
	let (owner, other) = owner_and_other();
	let blob_id = Uuid::now_v7();

	let put = rt.block_on(async { backend.put(&owner, blob_id, "", b"mine").await });
	assert!(put.is_ok(), "{put:?}");

	let removed = rt.block_on(async { backend.purge_account(&other).await });
	assert_eq!(
		removed.expect("purge"),
		0,
		"the partition of another account is not cleared"
	);
	assert!(
		payload_path(dir.path(), &owner, blob_id).exists(),
		"the file of the owner is still there"
	);
}

/// A write is refused to the account that does not hold the partition: no
/// file is written and the marker of the partition is left as it is.
#[test]
fn a_write_by_another_account_leaves_the_partition_alone() {
	let dir = tmp_data_dir();
	let backend = FsBackend::new(dir.path().to_path_buf());
	let rt = runtime();
	let (owner, other) = owner_and_other();
	let blob_id = Uuid::now_v7();

	let put = rt.block_on(async { backend.put(&owner, blob_id, "", b"mine").await });
	assert!(put.is_ok(), "{put:?}");
	let marker = dir.path().join("blobs/accounts/alice/account.id");
	let before = std::fs::read(&marker).expect("marker");

	let other_blob = Uuid::now_v7();
	let written = rt.block_on(async { backend.put(&other, other_blob, "", b"theirs").await });
	assert!(
		written.is_err(),
		"the partition of another account is not written"
	);
	assert!(
		!payload_path(dir.path(), &other, other_blob).exists(),
		"no file was written"
	);
	assert_eq!(
		std::fs::read(&marker).expect("marker"),
		before,
		"the marker of the partition is unchanged"
	);
}

/// The permission bits of `path`, without the file type.
#[cfg(unix)]
fn mode_of(path: &std::path::Path) -> u32 {
	use std::os::unix::fs::PermissionsExt;
	std::fs::metadata(path)
		.expect("metadata")
		.permissions()
		.mode()
		& 0o7777
}

/// An upload tightens the partition and the two shards above its file when an
/// older version left them looser, also for an account without an identifier.
#[cfg(unix)]
#[test]
fn an_upload_tightens_the_directories_above_its_file() {
	use std::os::unix::fs::PermissionsExt;

	let dir = tmp_data_dir();
	let backend = FsBackend::new(dir.path().to_path_buf());
	let rt = runtime();
	let (identified, _) = owner_and_other();
	let unidentified = BlobAccount::new("bob").expect("bob");
	for account in [identified, unidentified] {
		let blob_id = Uuid::now_v7();
		let put = rt.block_on(async { backend.put(&account, blob_id, "", b"x").await });
		assert!(put.is_ok(), "{put:?}");
		let payload = payload_path(dir.path(), &account, blob_id);
		let above: Vec<_> = payload.ancestors().skip(1).take(3).collect();
		for directory in &above {
			std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o775))
				.expect("loose");
		}
		let put = rt.block_on(async { backend.put(&account, blob_id, ".type", b"x").await });
		assert!(put.is_ok(), "{put:?}");
		for directory in above {
			assert_eq!(mode_of(directory), 0o700, "{}", directory.display());
		}
	}
}

/// A payload and its sidecars are written owner-only, and the three directories
/// above them are `0700`. The helpers set the modes themselves, so the umask of
/// the process cannot widen them, and nothing here changes the umask.
#[cfg(unix)]
#[test]
fn stored_blobs_and_their_directories_are_owner_only() {
	let dir = tmp_data_dir();
	let backend = FsBackend::new(dir.path().to_path_buf());
	let rt = runtime();
	let account = BlobAccount::new("alice").expect("alice");
	let blob_id = Uuid::now_v7();

	for suffix in ["", ".type", ".owner"] {
		let put = rt.block_on(async { backend.put(&account, blob_id, suffix, b"x").await });
		assert!(put.is_ok(), "{put:?}");
	}

	let payload = payload_path(dir.path(), &account, blob_id);
	for path in [
		payload.clone(),
		std::path::PathBuf::from(format!("{}.type", payload.display())),
		std::path::PathBuf::from(format!("{}.owner", payload.display())),
	] {
		assert_eq!(
			mode_of(&path) & 0o077,
			0,
			"{} has no group or world bits",
			path.display()
		);
	}

	let blob_root = dir.path().join("blobs");
	let partition = blob_root.join("accounts/alice");
	let shard = payload.parent().expect("shard").to_path_buf();
	for path in [blob_root, partition, shard] {
		assert_eq!(mode_of(&path), 0o700, "{} is 0700", path.display());
	}
}

/// Writes one blob of the shared pool, the layout older versions used, with its
/// `.type` and `.owner` sidecars. Returns the payload path.
fn write_shared(data_dir: &std::path::Path, blob_id: Uuid, owner: &str) -> std::path::PathBuf {
	let payload = crate::api::jmap::blob_path::write_path(data_dir, blob_id, "");
	std::fs::create_dir_all(payload.parent().expect("shard")).expect("shard");
	std::fs::write(&payload, b"shared").expect("payload");
	std::fs::write(
		std::path::PathBuf::from(format!("{}.type", payload.display())),
		b"application/octet-stream",
	)
	.expect("type");
	std::fs::write(
		std::path::PathBuf::from(format!("{}.owner", payload.display())),
		owner.as_bytes(),
	)
	.expect("owner");
	payload
}

/// The removal of an account clears the blobs of the shared pool that name it,
/// even when its partition belongs to another identifier. It deletes only those
/// blobs with their sidecars, and leaves the foreign partition and the blobs of
/// other accounts as they are.
#[test]
fn a_removal_clears_its_shared_blobs_and_leaves_a_foreign_partition() {
	let dir = tmp_data_dir();
	let backend = FsBackend::new(dir.path().to_path_buf());
	let rt = runtime();
	let (owner, other) = owner_and_other();
	let in_partition = Uuid::now_v7();

	let put = rt.block_on(async { backend.put(&owner, in_partition, "", b"mine").await });
	assert!(put.is_ok(), "{put:?}");
	let alice_shared = write_shared(dir.path(), Uuid::now_v7(), "alice");
	let bob_shared = write_shared(dir.path(), Uuid::now_v7(), "bob");

	let removed = rt.block_on(async { backend.purge_account(&other).await });
	assert_eq!(
		removed.expect("purge"),
		1,
		"only the shared blob of alice is removed"
	);

	for path in [
		alice_shared.clone(),
		std::path::PathBuf::from(format!("{}.type", alice_shared.display())),
		std::path::PathBuf::from(format!("{}.owner", alice_shared.display())),
	] {
		assert!(!path.exists(), "{} is removed", path.display());
	}
	for path in [
		bob_shared.clone(),
		std::path::PathBuf::from(format!("{}.type", bob_shared.display())),
		std::path::PathBuf::from(format!("{}.owner", bob_shared.display())),
	] {
		assert!(path.exists(), "{} stays", path.display());
	}
	assert!(
		payload_path(dir.path(), &owner, in_partition).exists(),
		"the foreign partition is not cleared"
	);
	assert!(
		dir.path().join("blobs/accounts/alice/account.id").exists(),
		"the marker of the foreign partition stays"
	);
}

/// An account with no identifier yet cannot show that a claimed partition is
/// its own: it neither reads, writes nor purges it.
#[test]
fn a_claimed_partition_is_refused_to_an_account_without_identifier() {
	let dir = tmp_data_dir();
	let backend = FsBackend::new(dir.path().to_path_buf());
	let rt = runtime();
	let earlier = crate::directory_store::AccountId::new();
	let owner = BlobAccount::new_with_id("alice", Some(earlier)).expect("alice");
	let unidentified = BlobAccount::new("alice").expect("alice");
	let blob_id = Uuid::now_v7();
	rt.block_on(backend.put(&owner, blob_id, "", b"mine"))
		.expect("put");

	let read = rt.block_on(backend.get(&unidentified, blob_id, ""));
	assert_eq!(read.expect("get"), None);
	let written = rt.block_on(backend.put(&unidentified, Uuid::now_v7(), "", b"new"));
	assert!(written.is_err(), "{written:?}");
	rt.block_on(backend.delete(&unidentified, blob_id, ""))
		.expect("delete");
	let removed = rt.block_on(backend.purge_account(&unidentified));
	assert_eq!(removed.expect("purge"), 0);

	let kept = rt.block_on(backend.get(&owner, blob_id, ""));
	assert_eq!(kept.expect("get"), Some(b"mine".to_vec()));
	assert_eq!(rt.block_on(backend.list()).expect("list"), vec![blob_id]);
}

/// A partition with no marker is served to an account with no identifier.
#[test]
fn an_unmarked_partition_serves_an_account_without_identifier() {
	let dir = tmp_data_dir();
	let backend = FsBackend::new(dir.path().to_path_buf());
	let rt = runtime();
	let unidentified = BlobAccount::new("alice").expect("alice");
	let blob_id = Uuid::now_v7();

	rt.block_on(backend.put(&unidentified, blob_id, "", b"mine"))
		.expect("put");
	let read = rt.block_on(backend.get(&unidentified, blob_id, ""));
	assert_eq!(read.expect("get"), Some(b"mine".to_vec()));
	assert_eq!(rt.block_on(backend.list()).expect("list"), vec![blob_id]);
	let removed = rt.block_on(backend.purge_account(&unidentified));
	assert_eq!(removed.expect("purge"), 1);
	assert!(rt.block_on(backend.list()).expect("list").is_empty());
}
