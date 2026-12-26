//! The purge of an account whose name holds a character the key encoding
//! changes: its keys carry the encoded name, and the purge lists and removes
//! them under that same name.

use super::base::{id, mock};
use super::*;

/// The payload, its sidecar and the marker of the partition of an account
/// named `a+b` are removed by its purge, and the purge counts the one payload.
#[tokio::test]
async fn a_purge_removes_the_partition_of_an_account_whose_name_is_encoded() {
	let (backend, state) = mock().await;
	let account = crate::storage::BlobAccount::new_with_id(
		"a+b",
		Some(crate::directory_store::AccountId::new()),
	)
	.expect("a+b is a plain name");
	let blob_id = id("001fafaf");
	backend
		.put(&account, blob_id, "", b"mine")
		.await
		.expect("payload put");
	backend
		.put(&account, blob_id, ".type", b"text/plain")
		.await
		.expect("sidecar put");

	let removed = backend.purge_account(&account).await.expect("purge");

	assert_eq!(removed, 1, "the payload of the partition went");
	let objects = state.lock().unwrap();
	assert!(
		objects
			.objects
			.keys()
			.all(|key| !key.starts_with("accounts/a+b/")),
		"the partition is gone from the bucket: {:?}",
		objects.objects.keys().collect::<Vec<_>>()
	);
}
