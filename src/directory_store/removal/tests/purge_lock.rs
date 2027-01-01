//! A removal holds its removal lock until the purge of its blobs has ended,
//! also when its caller gives up half way: a second removal is refused until
//! the blobs are gone. The purge is paused by the filesystem backend itself.

use std::time::Duration;

use super::base::{seed, store_and_spool};
use super::*;
use crate::pause::hold;
use crate::storage::{BlobAccount, BlobBackend, FsBackend};
use uuid::Uuid;

#[tokio::test]
async fn a_removal_given_up_during_its_purge_keeps_the_lock_until_the_purge_ends() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, spool) = store_and_spool(dir.path());
	seed(dir.path(), &store, &spool, "dora");
	let blobs = FsBackend::new(dir.path().to_path_buf());
	let dora = BlobAccount::new_with_id("dora", store.account_id("dora")).expect("dora");
	blobs
		.put(&dora, Uuid::now_v7(), "", b"dora's blob")
		.await
		.expect("put");
	let mut paused = hold("blob_purge_checked", &dir.path().display().to_string());

	let mut removal = Box::pin(remove_account_on(
		&store,
		&spool,
		dir.path(),
		"dora",
		QueuePolicy::Drain,
		None,
		&blobs,
		|_| true,
	));
	tokio::select! {
		_ = &mut removal => panic!("the removal ended before its purge"),
		reached = paused.reached() => assert!(reached, "the purge never reached its check"),
	}
	// The caller gives up while the purge is paused on its blocking thread.
	drop(removal);

	let refused = store.running_removal("dora");
	assert!(
		matches!(refused, Err(StoreError::BeingRemoved(_))),
		"a second removal is refused while the purge runs"
	);

	drop(paused);
	for _ in 0..500 {
		if store.running_removal("dora").is_ok() {
			return;
		}
		tokio::time::sleep(Duration::from_millis(10)).await;
	}
	panic!("the removal lock is not released when the purge ends");
}
