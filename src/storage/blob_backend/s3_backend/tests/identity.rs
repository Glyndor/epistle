//! Tests of the partition identity of the S3 backend: a partition records the
//! identifier of the account it belongs to, so a name taken again is not
//! served the blobs of the account that held it before.

use super::base::{alice, id, mock, object};
use super::*;

/// The partition of an account records the identifier of the account it
/// belongs to: the account that takes the name later does not read what that
/// one wrote, and the removal of an account does not clear the partition of
/// another one.
#[tokio::test]
async fn a_partition_of_another_account_is_neither_read_nor_cleared() {
	let (backend, state) = mock().await;
	let blob_id = id("0017abab");
	let earlier = crate::directory_store::AccountId::new();
	let later = crate::directory_store::AccountId::new();
	let owner = crate::storage::BlobAccount::new_with_id("alice", Some(earlier)).expect("alice");
	let other = crate::storage::BlobAccount::new_with_id("alice", Some(later)).expect("alice");

	backend
		.put(&owner, blob_id, "", b"mine")
		.await
		.expect("put");
	// The partition records the identifier of the account that wrote it.
	assert!(
		state
			.lock()
			.unwrap()
			.objects
			.contains_key("accounts/alice/account.id"),
		"the partition records the account it belongs to"
	);

	// The account that holds the partition reads its own blob.
	let read = backend.get(&owner, blob_id, "").await.expect("get");
	assert_eq!(read, Some(b"mine".to_vec()));

	// Another account that took the name does not.
	let read = backend.get(&other, blob_id, "").await.expect("get");
	assert_eq!(read, None, "the partition of another account is not read");

	// And its removal leaves the partition as it is.
	let removed = backend.purge_account(&other).await.expect("purge");
	assert_eq!(
		removed, 0,
		"the partition of another account is not cleared"
	);
	assert!(
		state
			.lock()
			.unwrap()
			.objects
			.contains_key(&format!("accounts/alice/{blob_id}")),
		"the blob stays"
	);

	// The account the partition belongs to clears it.
	let removed = backend.purge_account(&owner).await.expect("purge");
	assert_eq!(removed, 1);
	assert!(
		state.lock().unwrap().objects.is_empty(),
		"the partition is gone"
	);
}

/// The usage of an account whose name needs encoding counts its blobs: the
/// listing of its prefix is asked with the name encoded.
#[tokio::test]
async fn the_usage_of_an_account_whose_name_needs_encoding_counts_its_blobs() {
	let (backend, _state) = mock().await;
	let blob_id = id("000c0c0c");
	let plus = crate::storage::BlobAccount::new("a+b").expect("plain component");
	backend
		.put(&plus, blob_id, "", b"12345")
		.await
		.expect("put");

	let blobs = backend.account_blobs(&plus).await.expect("listing");
	assert_eq!(blobs.len(), 1, "{blobs:?}");
	assert_eq!(blobs[0].id, blob_id);
	assert_eq!(blobs[0].bytes, 5);
}

/// A shared blob whose id is written in capitals is purged under the spelling
/// the bucket holds, with its owner sidecar.
#[tokio::test]
async fn a_shared_blob_whose_id_is_in_capitals_is_purged_under_its_own_name() {
	let (backend, state) = mock().await;
	let upper = "ABCDEF01-0000-7000-8000-00000000AB01";
	{
		let mut s = state.lock().unwrap();
		s.objects.insert(upper.to_string(), object(b"payload"));
		s.objects.insert(format!("{upper}.owner"), object(b"alice"));
	}

	let removed = backend.purge_account(&alice()).await.expect("purge");

	assert_eq!(removed, 1);
	assert!(state.lock().unwrap().objects.is_empty());
}
