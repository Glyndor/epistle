//! What a removal that runs beside the ownership pass, an emptied partition
//! and an expired blob leave in the bucket.

use super::base::{id, mock};
use super::*;
use crate::directory_store::AccountId;
use crate::storage::BlobAccount;
use crate::storage::blob_usage::correct;

async fn plant(backend: &S3Backend, key: String, bytes: &[u8]) {
	S3Backend::put_key(backend.inner.clone(), key, bytes.to_vec())
		.await
		.expect("the object is planted");
}

fn holder(id: AccountId) -> BlobAccount {
	BlobAccount::new_with_id("alice", Some(id)).expect("alice")
}

/// The ownership pass as the next start runs it, alice being the only account.
async fn next_start(backend: &S3Backend, alice: AccountId) -> u64 {
	backend
		.fill_account_ids(&[("alice".to_string(), alice)])
		.await
		.expect("fill")
}

#[tokio::test]
async fn a_partition_emptied_after_the_listing_is_not_claimed() {
	let (backend, state) = mock().await;
	let payload = format!("accounts/alice/{}", id("0040abab"));
	plant(&backend, payload.clone(), b"last").await;
	state.lock().unwrap().gone_after_listing = vec![payload];
	let accounts = [("alice".to_string(), AccountId::new())];

	let written = backend.fill_account_ids(&accounts).await.expect("fill");

	assert_eq!(written, 0);
	assert!(state.lock().unwrap().objects.is_empty());
}

/// The account goes while the pass claims its partition: the marker stays over
/// nothing, and a new account of that name takes the partition at the next
/// pass.
#[tokio::test]
async fn a_new_holder_takes_a_partition_emptied_while_the_pass_claimed_it() {
	let (backend, state) = mock().await;
	let payload = format!("accounts/alice/{}", id("0041abab"));
	plant(&backend, payload.clone(), b"last").await;
	state.lock().unwrap().gone_with_marker = vec![payload];
	let accounts = [("alice".to_string(), AccountId::new())];

	let written = backend.fill_account_ids(&accounts).await.expect("fill");

	assert_eq!(written, 1);
	let later_id = AccountId::new();
	let later = holder(later_id);
	let blob_id = id("0045abab");
	assert_eq!(backend.get(&later, blob_id, "").await.expect("get"), None);
	assert!(backend.put(&later, blob_id, "", b"new").await.is_err());
	next_start(&backend, later_id).await;
	backend.put(&later, blob_id, "", b"new").await.expect("put");
	let read = backend.get(&later, blob_id, "").await.expect("get");
	assert_eq!(read.as_deref(), Some(b"new".as_slice()));
}

#[tokio::test]
async fn after_a_purge_cut_before_the_marker_the_pass_frees_the_partition() {
	let (backend, state) = mock().await;
	let earlier = holder(AccountId::new());
	let later_id = AccountId::new();
	let later = holder(later_id);
	let old = id("0046abab");
	backend.put(&earlier, old, "", b"old").await.expect("put");
	let marker = S3Backend::marker_key(&earlier);
	state.lock().unwrap().fail_delete_of = Some(marker.clone());

	let purged = backend.purge_account(&earlier).await;

	assert!(purged.is_err(), "{purged:?}");
	assert!(state.lock().unwrap().objects.contains_key(&marker));
	let blob_id = id("0047abab");
	assert!(backend.put(&later, blob_id, "", b"new").await.is_err());
	state.lock().unwrap().fail_delete_of = None;
	next_start(&backend, later_id).await;
	backend.put(&later, blob_id, "", b"new").await.expect("put");
	let read = backend.get(&later, blob_id, "").await.expect("get");
	assert_eq!(read.as_deref(), Some(b"new".as_slice()));
	assert_eq!(backend.get(&later, old, "").await.expect("get"), None);
}

#[tokio::test]
async fn a_stopped_pass_writes_nothing() {
	let (backend, state) = mock().await;
	let blob_id = id("0048abab");
	plant(&backend, format!("{blob_id}"), b"legacy").await;
	plant(&backend, format!("{blob_id}.owner"), b"alice").await;

	backend.stop_passes();
	let filled = backend
		.fill_account_ids(&[("alice".to_string(), AccountId::new())])
		.await;

	assert!(filled.is_err(), "{filled:?}");
	assert_eq!(state.lock().unwrap().objects.len(), 2);
}

#[tokio::test]
async fn the_pass_gives_an_empty_partition_to_the_present_holder_of_the_name() {
	let (backend, state) = mock().await;
	let blob_id = id("0042abab");
	let earlier = holder(AccountId::new());
	let later_id = AccountId::new();
	let later = holder(later_id);
	let marker = S3Backend::marker_key(&earlier);
	let record = format!("{}\n", earlier.id().expect("id"));
	plant(&backend, marker.clone(), record.as_bytes()).await;
	assert!(backend.put(&later, blob_id, "", b"new").await.is_err());

	let written = next_start(&backend, later_id).await;

	assert_eq!(written, 1);
	assert_eq!(
		state.lock().unwrap().objects[&marker].bytes,
		format!("{later_id}\n").into_bytes()
	);
	backend.put(&later, blob_id, "", b"new").await.expect("put");
	let read = backend.get(&later, blob_id, "").await.expect("get");
	assert_eq!(read.as_deref(), Some(b"new".as_slice()));
}

/// The marker stays while an account holds the identifier it names, under any
/// name, and when the accounts given are not every account.
#[tokio::test]
async fn the_pass_keeps_the_marker_of_an_identifier_that_may_be_live() {
	for whole in [true, false] {
		let (backend, state) = mock().await;
		let earlier = AccountId::new();
		let later = AccountId::new();
		let marker = S3Backend::marker_key(&holder(earlier));
		let record = format!("{earlier}\n");
		plant(&backend, marker.clone(), record.as_bytes()).await;
		let mut accounts = vec![("alice".to_string(), later)];
		if whole {
			accounts.push(("bob".to_string(), earlier));
		} else {
			backend.keep_markers();
		}

		let written = backend.fill_account_ids(&accounts).await.expect("fill");

		assert_eq!(written, 0, "whole {whole}");
		assert_eq!(
			state.lock().unwrap().objects[&marker].bytes,
			record.into_bytes(),
			"whole {whole}"
		);
	}
}

#[tokio::test]
async fn an_expired_shared_blob_leaves_no_object() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (backend, state) = mock().await;
	let blob_id = id("0043abab");
	let alice = AccountId::new();
	let partitioned = format!("accounts/alice/{blob_id}");
	plant(&backend, partitioned.clone(), b"old").await;
	plant(&backend, format!("{blob_id}"), b"old").await;
	plant(&backend, format!("{blob_id}.type"), b"text/plain").await;
	plant(&backend, format!("{blob_id}.owner"), b"alice").await;
	let record = format!("{alice}\n");
	plant(&backend, format!("{blob_id}.owner-id"), record.as_bytes()).await;
	state
		.lock()
		.unwrap()
		.modified
		.insert(partitioned, "2000-01-01T00:00:00.000Z".to_string());
	let ttl = std::time::Duration::from_secs(24 * 3600);

	let removed = correct(&backend, dir.path(), &holder(alice), Some(ttl))
		.await
		.expect("expire");

	assert_eq!(removed, 1);
	let left: Vec<String> = state.lock().unwrap().objects.keys().cloned().collect();
	assert!(left.is_empty(), "{left:?}");
}

#[tokio::test]
async fn a_shared_blob_recorded_for_another_identifier_is_not_purged() {
	let (backend, state) = mock().await;
	let blob_id = id("0044abab");
	plant(&backend, format!("{blob_id}"), b"legacy").await;
	plant(&backend, format!("{blob_id}.owner"), b"alice").await;
	let record = format!("{}\n", AccountId::new());
	plant(&backend, format!("{blob_id}.owner-id"), record.as_bytes()).await;

	let purged = backend.purge_account(&holder(AccountId::new())).await;

	assert_eq!(purged.expect("purge"), 0);
	assert_eq!(state.lock().unwrap().objects.len(), 3);
}

#[tokio::test]
async fn a_marker_of_an_account_created_during_the_pass_is_kept() {
	let (backend, state) = mock().await;
	let created = AccountId::new();
	let marker = "accounts/alice/account.id".to_string();
	plant(&backend, marker.clone(), format!("{created}\n").as_bytes()).await;
	// Not in the accounts the pass is given; there by the time it asks.
	backend.confirm_retired(std::sync::Arc::new(move |_, retired, _| retired != created));

	assert_eq!(next_start(&backend, AccountId::new()).await, 0);

	let standing = state.lock().unwrap().objects[&marker].bytes.clone();
	assert_eq!(standing, format!("{created}\n").into_bytes());
}
