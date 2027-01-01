//! `release_empty` on S3: the marker of a partition is removed only for the
//! identifier it records, and only when no payload is left under it.

use super::base::{id, mock};
use super::*;

/// `release_empty` on S3 removes the marker only for the identifier it
/// records, and only when no payload is left under the partition.
#[tokio::test]
async fn release_empty_removes_the_marker_of_an_empty_partition_of_its_own_and_nothing_else() {
	let (backend, _state) = mock().await;
	let ours = crate::directory_store::AccountId::new();
	let alice = crate::storage::BlobAccount::new_with_id("alice", Some(ours)).expect("alice");
	let foreign = crate::storage::BlobAccount::new_with_id(
		"alice",
		Some(crate::directory_store::AccountId::new()),
	)
	.expect("foreign");
	S3Backend::put_key(
		backend.inner.clone(),
		S3Backend::marker_key(&alice),
		format!("{ours}\n").into_bytes(),
	)
	.await
	.expect("the marker is planted");
	let blob_id = id("0019abad");
	backend
		.put(&alice, blob_id, "", b"mine")
		.await
		.expect("put");

	backend.release_empty(&alice).await.expect("release");
	assert_eq!(
		S3Backend::partition_id(&backend.inner, &alice)
			.await
			.expect("look"),
		Some(ours),
		"a payload keeps the marker"
	);

	backend.release_empty(&foreign).await.expect("release");
	assert_eq!(
		S3Backend::partition_id(&backend.inner, &alice)
			.await
			.expect("look"),
		Some(ours),
		"another identifier's marker is kept"
	);

	backend.delete(&alice, blob_id, "").await.expect("delete");
	backend.release_empty(&alice).await.expect("release");
	assert_eq!(
		S3Backend::partition_id(&backend.inner, &alice)
			.await
			.expect("look"),
		None,
		"an empty partition of its own marker goes"
	);
}

/// `release_empty` on S3 keeps a marker that records no identifier.
#[tokio::test]
async fn release_empty_keeps_a_malformed_marker() {
	let (backend, _state) = mock().await;
	let alice = crate::storage::BlobAccount::new_with_id(
		"alice",
		Some(crate::directory_store::AccountId::new()),
	)
	.expect("alice");
	S3Backend::put_key(
		backend.inner.clone(),
		S3Backend::marker_key(&alice),
		b"not an identifier\n".to_vec(),
	)
	.await
	.expect("the marker is planted");

	backend.release_empty(&alice).await.expect("release");
	assert_eq!(
		S3Backend::get_key(backend.inner.clone(), S3Backend::marker_key(&alice))
			.await
			.expect("marker"),
		Some(b"not an identifier\n".to_vec()),
		"a marker that records no identifier is kept"
	);
}
