//! The same on disk: an emptied partition, an expired shared blob, and where
//! the ownership pass runs and when it ends.

use std::time::Duration;

use super::*;
use crate::api::jmap::blob_path;
use crate::directory_store::AccountId;

fn holder(id: AccountId) -> BlobAccount {
	BlobAccount::new_with_id("alice", Some(id)).expect("alice")
}

/// Plant a shared blob of alice's with no identifier recorded.
fn plant_shared(data_dir: &std::path::Path, id: Uuid) {
	let payload = blob_path::write_path(data_dir, id, "");
	std::fs::create_dir_all(payload.parent().expect("parent")).expect("dirs");
	std::fs::write(&payload, b"legacy").expect("payload");
	std::fs::write(blob_path::write_path(data_dir, id, ".owner"), "alice").expect("owner");
}

#[tokio::test]
async fn an_emptied_partition_is_not_claimed() {
	let dir = tempfile::tempdir().expect("tempdir");
	let backend = FsBackend::new(dir.path().to_path_buf());
	let id = Uuid::now_v7();
	let nameless = BlobAccount::new("alice").expect("alice");
	backend.put(&nameless, id, "", b"p").await.expect("put");
	backend.delete(&nameless, id, "").await.expect("delete");
	let alice = AccountId::new();

	let written = backend
		.fill_account_ids(&[("alice".to_string(), alice)])
		.await
		.expect("fill");

	assert_eq!(written, 0);
	assert_eq!(
		blob_path::checked_partition_id(dir.path(), &holder(alice)).expect("marker"),
		None
	);
}

/// The ownership pass as the next start runs it, alice being the only account.
async fn next_start(backend: &FsBackend, alice: AccountId) -> u64 {
	backend
		.fill_account_ids(&[("alice".to_string(), alice)])
		.await
		.expect("fill")
}

#[tokio::test]
async fn the_pass_gives_an_empty_partition_to_the_present_holder_of_the_name() {
	let dir = tempfile::tempdir().expect("tempdir");
	let backend = FsBackend::new(dir.path().to_path_buf());
	let id = Uuid::now_v7();
	let earlier = holder(AccountId::new());
	let later_id = AccountId::new();
	let later = holder(later_id);
	backend.put(&earlier, id, "", b"old").await.expect("put");
	backend.delete(&earlier, id, "").await.expect("delete");
	assert!(backend.put(&later, id, "", b"new").await.is_err());

	assert_eq!(next_start(&backend, later_id).await, 1);

	backend.put(&later, id, "", b"new").await.expect("put");
	let read = backend.get(&later, id, "").await.expect("get");
	assert_eq!(read.as_deref(), Some(b"new".as_slice()));
	assert!(backend.put(&earlier, id, "", b"old").await.is_err());
}

/// The marker stays while an account holds the identifier it names, under any
/// name, and when the accounts given are not every account.
#[tokio::test]
async fn the_pass_keeps_the_marker_of_an_identifier_that_may_be_live() {
	for whole in [true, false] {
		let dir = tempfile::tempdir().expect("tempdir");
		let backend = FsBackend::new(dir.path().to_path_buf());
		let id = Uuid::now_v7();
		let earlier = AccountId::new();
		let owner = holder(earlier);
		backend.put(&owner, id, "", b"old").await.expect("put");
		backend.delete(&owner, id, "").await.expect("delete");
		let mut accounts = vec![("alice".to_string(), AccountId::new())];
		if whole {
			accounts.push(("bob".to_string(), earlier));
		} else {
			backend.keep_markers();
		}

		let written = backend.fill_account_ids(&accounts).await.expect("fill");

		assert_eq!(written, 0, "whole {whole}");
		assert_eq!(
			blob_path::checked_partition_id(dir.path(), &owner).expect("marker"),
			Some(earlier),
			"whole {whole}"
		);
	}
}

/// A shared blob of another account answers as absent whatever its file says:
/// here it cannot be read at all.
#[tokio::test]
async fn a_foreign_shared_blob_is_refused_before_its_file_is_read() {
	let dir = tempfile::tempdir().expect("tempdir");
	let backend = FsBackend::new(dir.path().to_path_buf());
	let id = Uuid::now_v7();
	plant_shared(dir.path(), id);
	let payload = blob_path::write_path(dir.path(), id, "");
	std::fs::remove_file(&payload).expect("remove");
	std::fs::create_dir(&payload).expect("a folder where the payload was");
	let bob = BlobAccount::new_with_id("bob", Some(AccountId::new())).expect("bob");

	assert_eq!(backend.get(&bob, id, "").await.expect("get"), None);
}

/// What a purge cut before the marker leaves: the sidecars and the marker.
#[tokio::test]
async fn after_a_purge_cut_before_the_marker_the_pass_frees_the_partition() {
	let dir = tempfile::tempdir().expect("tempdir");
	let backend = FsBackend::new(dir.path().to_path_buf());
	let earlier = holder(AccountId::new());
	let later_id = AccountId::new();
	let later = holder(later_id);
	let old = Uuid::now_v7();
	backend.put(&earlier, old, "", b"old").await.expect("put");
	backend
		.put(&earlier, old, ".type", b"text/plain")
		.await
		.expect("type");
	backend.delete(&earlier, old, "").await.expect("delete");

	assert_eq!(backend.get(&later, old, "").await.expect("get"), None);
	let id = Uuid::now_v7();
	assert!(backend.put(&later, id, "", b"new").await.is_err());
	next_start(&backend, later_id).await;
	backend.put(&later, id, "", b"new").await.expect("put");

	let read = backend.get(&later, id, "").await.expect("get");
	assert_eq!(read.as_deref(), Some(b"new".as_slice()));
}

#[test]
fn an_expired_shared_blob_leaves_no_file() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = Uuid::now_v7();
	plant_shared(dir.path(), id);
	for suffix in blob_path::SUFFIXES {
		let path = blob_path::write_path(dir.path(), id, suffix);
		std::fs::write(&path, "alice").expect("sidecar");
	}
	std::thread::sleep(Duration::from_millis(20));

	let removed = crate::api::reclaim_blobs(dir.path(), Duration::ZERO);

	assert_eq!(removed, 1);
	for suffix in blob_path::SUFFIXES {
		let path = blob_path::write_path(dir.path(), id, suffix);
		assert!(!path.exists(), "{suffix:?}");
	}
}

/// With the only blocking thread taken, a pass that runs off the runtime
/// cannot finish; one that ran on the worker would.
#[test]
fn the_ownership_pass_runs_off_the_runtime() {
	let dir = tempfile::tempdir().expect("tempdir");
	plant_shared(dir.path(), Uuid::now_v7());
	let backend = FsBackend::new(dir.path().to_path_buf());
	let accounts = [("alice".to_string(), AccountId::new())];
	let runtime = tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.max_blocking_threads(1)
		.build()
		.expect("runtime");

	runtime.block_on(async {
		let (release, held) = std::sync::mpsc::channel::<()>();
		let blocker = tokio::task::spawn_blocking(move || held.recv());
		let mut fill = std::pin::pin!(backend.fill_account_ids(&accounts));
		let early = tokio::time::timeout(Duration::from_millis(100), &mut fill).await;
		assert!(early.is_err(), "the pass ran on the worker");
		release.send(()).expect("release");
		blocker.await.expect("join").expect("released");
		assert_eq!(fill.await.expect("fill"), 1);
	});
}

#[tokio::test]
async fn a_stopped_pass_writes_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = Uuid::now_v7();
	plant_shared(dir.path(), id);
	let backend = FsBackend::new(dir.path().to_path_buf());

	backend.stop_passes();
	let filled = backend
		.fill_account_ids(&[("alice".to_string(), AccountId::new())])
		.await;

	assert!(filled.is_err(), "{filled:?}");
	assert!(!blob_path::write_path(dir.path(), id, ".owner-id").exists());
}

/// A partition with many shards and no payload, under the marker of an earlier
/// holder. A walk of it fails on the shard that cannot be read.
#[cfg(unix)]
#[tokio::test]
async fn a_read_and_a_removal_under_a_foreign_marker_walk_nothing() {
	use std::os::unix::fs::PermissionsExt;

	let dir = tempfile::tempdir().expect("tempdir");
	let backend = FsBackend::new(dir.path().to_path_buf());
	let earlier = holder(AccountId::new());
	let later = holder(AccountId::new());
	let id = Uuid::now_v7();
	backend.put(&earlier, id, "", b"old").await.expect("put");
	backend.delete(&earlier, id, "").await.expect("delete");
	let partition = blob_path::account_dir(dir.path(), &earlier).expect("partition");
	for shard in 0..32u8 {
		std::fs::create_dir_all(partition.join(format!("{shard:02x}/00"))).expect("shard");
	}
	let closed = partition.join("00/00");
	std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).expect("close");

	let read = backend.get(&later, id, "").await;
	let removal = backend.delete(&later, id, "").await;
	std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o700)).expect("open");

	assert_eq!(read.expect("get"), None);
	removal.expect("delete");
}
