//! A partition handed from a former holder of its name to the present one
//! while the former holder writes: the former holder's payload is never left
//! under the new holder, and a pass that replaces a marker takes it back when
//! a payload of the former holder has landed.

use std::sync::Arc;

use super::*;
use crate::api::jmap::blob_path;
use crate::directory_store::AccountId;

#[tokio::test]
async fn a_former_holder_put_claimed_before_the_handover_is_refused_and_leaves_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let key = dir.path().display().to_string();
	let backend = Arc::new(FsBackend::new(dir.path().to_path_buf()));
	let (former, new_holder) = (AccountId::new(), AccountId::new());
	let old = BlobAccount::new_with_id("alice", Some(former)).expect("alice");
	let new = BlobAccount::new_with_id("alice", Some(new_holder)).expect("alice");
	let id = Uuid::now_v7();
	blob_path::claim_partition(dir.path(), &old).expect("claim");
	let mut paused = crate::pause::hold("blob_put_claimed", &key);
	let put = tokio::spawn({
		let (backend, old) = (Arc::clone(&backend), old.clone());
		async move { backend.put(&old, id, "", b"former payload").await }
	});
	assert!(paused.reached().await, "the put reached its claim");

	let written = backend
		.fill_account_ids(&[("alice".to_string(), new_holder)])
		.await
		.expect("pass");
	assert_eq!(written, 1, "the pass hands the partition to the new holder");
	drop(paused);

	assert!(
		put.await.expect("join").is_err(),
		"the former holder's payload is refused"
	);
	assert_eq!(
		blob_path::checked_partition_id(dir.path(), &new).expect("marker"),
		Some(new_holder)
	);
	assert!(
		blob_path::walk_account(dir.path(), &new).is_empty(),
		"no payload of the former holder stays"
	);
	assert!(backend.get(&new, id, "").await.expect("read").is_none());
}

#[tokio::test]
async fn a_former_holder_payload_present_when_the_pass_looks_keeps_its_marker() {
	let dir = tempfile::tempdir().expect("tempdir");
	let key = dir.path().display().to_string();
	let backend = Arc::new(FsBackend::new(dir.path().to_path_buf()));
	let (former, new_holder) = (AccountId::new(), AccountId::new());
	let old = BlobAccount::new_with_id("alice", Some(former)).expect("alice");
	let new = BlobAccount::new_with_id("alice", Some(new_holder)).expect("alice");
	let id = Uuid::now_v7();
	blob_path::claim_partition(dir.path(), &old).expect("claim");
	let mut paused = crate::pause::hold("blob_put_written", &key);
	let put = tokio::spawn({
		let (backend, old) = (Arc::clone(&backend), old.clone());
		async move { backend.put(&old, id, "", b"former payload").await }
	});
	assert!(paused.reached().await, "the put reached its written step");

	// The payload is on disk, so the pass keeps the marker of the former holder.
	let written = backend
		.fill_account_ids(&[("alice".to_string(), new_holder)])
		.await
		.expect("pass");
	assert_eq!(written, 0, "the pass keeps the marker");
	drop(paused);

	assert!(
		put.await.expect("join").is_ok(),
		"the former holder's put lands"
	);
	assert_eq!(
		blob_path::checked_partition_id(dir.path(), &old).expect("marker"),
		Some(former)
	);
	assert_eq!(
		backend.get(&old, id, "").await.expect("read"),
		Some(b"former payload".to_vec())
	);
	assert!(backend.get(&new, id, "").await.expect("read").is_none());
}

#[tokio::test]
async fn a_former_holder_put_ending_during_the_handover_leaves_the_marker_of_the_former_holder() {
	let dir = tempfile::tempdir().expect("tempdir");
	let key = dir.path().display().to_string();
	let backend = Arc::new(FsBackend::new(dir.path().to_path_buf()));
	let (former, new_holder) = (AccountId::new(), AccountId::new());
	let old = BlobAccount::new_with_id("alice", Some(former)).expect("alice");
	let new = BlobAccount::new_with_id("alice", Some(new_holder)).expect("alice");
	let id = Uuid::now_v7();
	blob_path::claim_partition(dir.path(), &old).expect("claim");
	let mut paused = crate::pause::hold("blob_marker_checked", &key);
	let pass = tokio::spawn({
		let backend = Arc::clone(&backend);
		async move {
			backend
				.fill_account_ids(&[("alice".to_string(), new_holder)])
				.await
		}
	});
	assert!(paused.reached().await, "the pass reached its marker check");

	backend
		.put(&old, id, "", b"former payload")
		.await
		.expect("the former holder's put ends");
	drop(paused);

	let written = pass.await.expect("join").expect("pass");
	assert_eq!(written, 0, "the pass takes its replacement back");
	assert_eq!(
		blob_path::checked_partition_id(dir.path(), &old).expect("marker"),
		Some(former)
	);
	assert_eq!(
		backend.get(&old, id, "").await.expect("read"),
		Some(b"former payload".to_vec())
	);
	assert!(
		backend.get(&new, id, "").await.expect("read").is_none(),
		"the new holder cannot read the blob"
	);
}

#[tokio::test]
async fn a_new_holder_put_while_the_marker_is_replaced_is_refused_and_a_later_one_lands() {
	let dir = tempfile::tempdir().expect("tempdir");
	let key = dir.path().display().to_string();
	let backend = Arc::new(FsBackend::new(dir.path().to_path_buf()));
	let (former, new_holder) = (AccountId::new(), AccountId::new());
	let old = BlobAccount::new_with_id("alice", Some(former)).expect("alice");
	let new = BlobAccount::new_with_id("alice", Some(new_holder)).expect("alice");
	blob_path::claim_partition(dir.path(), &old).expect("claim");
	let mut paused = crate::pause::hold("blob_marker_replaced", &key);
	let pass = tokio::spawn({
		let backend = Arc::clone(&backend);
		async move {
			backend
				.fill_account_ids(&[("alice".to_string(), new_holder)])
				.await
		}
	});
	assert!(paused.reached().await, "the pass reached the replacement");

	let refused = backend.put(&new, Uuid::now_v7(), "", b"new payload").await;
	assert!(
		refused.is_err(),
		"the new holder's put is refused while the marker names nobody"
	);
	drop(paused);

	assert_eq!(pass.await.expect("join").expect("pass"), 1);
	assert_eq!(
		blob_path::checked_partition_id(dir.path(), &new).expect("marker"),
		Some(new_holder)
	);
	let id = Uuid::now_v7();
	backend
		.put(&new, id, "", b"new payload")
		.await
		.expect("the second put lands");
	assert_eq!(
		backend.get(&new, id, "").await.expect("read"),
		Some(b"new payload".to_vec())
	);
}

#[tokio::test]
async fn a_pass_after_a_stop_in_the_replacement_gives_the_partition_to_the_account() {
	let dir = tempfile::tempdir().expect("tempdir");
	let backend = FsBackend::new(dir.path().to_path_buf());
	let (former, new_holder) = (AccountId::new(), AccountId::new());
	let old = BlobAccount::new_with_id("alice", Some(former)).expect("alice");
	let new = BlobAccount::new_with_id("alice", Some(new_holder)).expect("alice");
	blob_path::claim_partition(dir.path(), &old).expect("claim");
	// The marker a stop after the first step leaves: an identifier nobody holds.
	let nobody = AccountId::new();
	let marker = blob_path::account_dir(dir.path(), &old)
		.expect("partition")
		.join(blob_path::PARTITION_ID);
	crate::storage::write_secret(&marker, format!("{nobody}\n").as_bytes()).expect("marker");

	let written = backend
		.fill_account_ids(&[("alice".to_string(), new_holder)])
		.await
		.expect("pass");
	assert_eq!(written, 1, "the next pass finishes the handover");
	assert_eq!(
		blob_path::checked_partition_id(dir.path(), &new).expect("marker"),
		Some(new_holder)
	);
}

#[tokio::test]
async fn a_replacement_whose_look_fails_gives_the_retired_marker_back() {
	use std::os::unix::fs::PermissionsExt;
	let dir = tempfile::tempdir().expect("tempdir");
	let backend = FsBackend::new(dir.path().to_path_buf());
	let (former, new_holder) = (AccountId::new(), AccountId::new());
	let old = BlobAccount::new_with_id("alice", Some(former)).expect("alice");
	let new = BlobAccount::new_with_id("alice", Some(new_holder)).expect("alice");
	blob_path::claim_partition(dir.path(), &old).expect("claim");
	backend
		.put(&old, Uuid::now_v7(), "", b"former payload")
		.await
		.expect("payload");
	// The shard above the payload cannot be read, so the look fails.
	let payload = blob_path::walk_account(dir.path(), &old)
		.into_iter()
		.next()
		.expect("payload")
		.1;
	let outer = payload
		.parent()
		.and_then(|inner| inner.parent())
		.expect("outer shard")
		.to_path_buf();
	let mode = |mode: u32| std::fs::set_permissions(&outer, std::fs::Permissions::from_mode(mode));
	mode(0o000).expect("the shard is closed");
	let result = blob_path::replace_marker(dir.path(), &new, former);
	mode(0o755).expect("the shard is opened again");

	assert!(result.is_err(), "the look fails");
	assert_eq!(
		blob_path::checked_partition_id(dir.path(), &old).expect("marker"),
		Some(former),
		"the retired marker is back"
	);
}

/// `release_empty` removes the marker only for the identifier it records, and
/// only when no payload is left: a payload, or another identifier's marker,
/// keeps it.
#[tokio::test]
async fn release_empty_removes_the_marker_of_an_empty_partition_of_its_own_and_nothing_else() {
	let dir = tempfile::tempdir().expect("tempdir");
	let backend = FsBackend::new(dir.path().to_path_buf());
	let (ours, other) = (AccountId::new(), AccountId::new());
	let alice = BlobAccount::new_with_id("alice", Some(ours)).expect("alice");
	let foreign = BlobAccount::new_with_id("alice", Some(other)).expect("foreign");
	blob_path::claim_partition(dir.path(), &alice).expect("claim");
	let marker = blob_path::account_dir(dir.path(), &alice)
		.expect("dir")
		.join(blob_path::PARTITION_ID);
	let blob_id = Uuid::now_v7();
	backend
		.put(&alice, blob_id, "", b"mine")
		.await
		.expect("put");

	backend.release_empty(&alice).await.expect("release");
	assert!(marker.exists(), "a payload keeps the marker");

	backend.release_empty(&foreign).await.expect("release");
	assert!(marker.exists(), "another identifier's marker is kept");

	backend.delete(&alice, blob_id, "").await.expect("delete");
	backend.release_empty(&alice).await.expect("release");
	assert!(
		!marker.exists(),
		"an empty partition of its own marker goes"
	);
}

/// `release_empty` removes the marker of an empty partition of its own, and
/// leaves an empty shard directory where it is; a later claim by another
/// identifier then succeeds.
#[tokio::test]
async fn release_empty_leaves_an_empty_shard_directory_and_a_later_claim_works() {
	let dir = tempfile::tempdir().expect("tempdir");
	let backend = FsBackend::new(dir.path().to_path_buf());
	let (ours, other) = (AccountId::new(), AccountId::new());
	let alice = BlobAccount::new_with_id("alice", Some(ours)).expect("alice");
	let foreign = BlobAccount::new_with_id("alice", Some(other)).expect("foreign");
	blob_path::claim_partition(dir.path(), &alice).expect("claim");
	let partition = blob_path::account_dir(dir.path(), &alice).expect("dir");
	let marker = partition.join(blob_path::PARTITION_ID);
	let shard = partition.join("00").join("ab");
	std::fs::create_dir_all(&shard).expect("shard");

	backend.release_empty(&alice).await.expect("release");
	assert!(!marker.exists(), "the marker of an empty partition goes");
	assert!(shard.is_dir(), "an empty shard directory is left in place");
	assert!(
		blob_path::claim_partition(dir.path(), &foreign).expect("claim"),
		"another identifier claims the partition"
	);
}

/// A marker that turns unreadable while the write waits at its look refuses
/// the put, and no payload is left on disk.
#[tokio::test]
async fn a_marker_unreadable_during_the_write_refuses_the_put_and_keeps_no_payload() {
	let dir = tempfile::tempdir().expect("tempdir");
	let backend = Arc::new(FsBackend::new(dir.path().to_path_buf()));
	let alice = BlobAccount::new_with_id("alice", Some(AccountId::new())).expect("alice");
	blob_path::claim_partition(dir.path(), &alice).expect("claim");
	let marker = blob_path::account_dir(dir.path(), &alice)
		.expect("dir")
		.join(blob_path::PARTITION_ID);
	let blob_id = Uuid::now_v7();
	let mut paused = crate::pause::hold("blob_put_written", &dir.path().display().to_string());
	let task = {
		let (backend, alice) = (backend.clone(), alice.clone());
		tokio::spawn(async move { backend.put(&alice, blob_id, "", b"mine").await })
	};
	assert!(paused.reached().await, "the put reached its look");
	std::fs::write(&marker, b"\xff not an identifier").expect("marker is broken");
	drop(paused);

	let result = task.await.expect("the put ends");
	assert!(result.is_err(), "the put is refused: {result:?}");
	let payload = blob_path::account_path(dir.path(), &alice, blob_id, "").expect("path");
	assert!(!payload.exists(), "no payload is left on disk");
}
