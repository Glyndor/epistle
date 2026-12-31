//! The partition of an account records the identifier of the account it
//! belongs to, and what it refuses to the account that took the name later.

use super::base::{id, mock, mock_with};
use super::*;

/// Plant the marker of a partition in the bucket: the object the backend
/// reads to learn whose the partition is. The bytes are what the marker
/// holds, right or wrong.
async fn plant_marker(backend: &S3Backend, account: &crate::storage::BlobAccount, bytes: Vec<u8>) {
	S3Backend::put_key(backend.inner.clone(), S3Backend::marker_key(account), bytes)
		.await
		.expect("the marker is planted");
}

/// The removal of a blob is refused to the account that does not hold the
/// partition: the blob of the account that wrote it stays.
#[tokio::test]
async fn a_delete_by_another_account_leaves_the_blob_alone() {
	let (backend, state) = mock().await;
	let blob_id = id("0018abab");
	let earlier = crate::directory_store::AccountId::new();
	let later = crate::directory_store::AccountId::new();
	let owner = crate::storage::BlobAccount::new_with_id("alice", Some(earlier)).expect("alice");
	let other = crate::storage::BlobAccount::new_with_id("alice", Some(later)).expect("alice");

	backend
		.put(&owner, blob_id, "", b"mine")
		.await
		.expect("put");

	let deleted = backend.delete(&other, blob_id, "").await;
	assert!(deleted.is_ok(), "{deleted:?}");

	assert!(
		state
			.lock()
			.unwrap()
			.objects
			.contains_key(&format!("accounts/alice/{blob_id}")),
		"the blob of the account that holds the partition stays"
	);
	let read = backend.get(&owner, blob_id, "").await.expect("get");
	assert_eq!(read, Some(b"mine".to_vec()));
}

/// A marker that cannot be read is an error, not an absent partition: a
/// bucket that refuses the read is not a partition that belongs to nobody.
#[tokio::test]
async fn a_marker_that_cannot_be_read_is_an_error_not_an_absent_partition() {
	let (backend, _state) = mock_with(|state| state.forbid_bucket = true).await;
	let alice = crate::storage::BlobAccount::new_with_id(
		"alice",
		Some(crate::directory_store::AccountId::new()),
	)
	.expect("alice");

	let recorded = S3Backend::partition_id(&backend.inner, &alice).await;

	assert!(
		matches!(recorded, Err(BlobError::Auth)),
		"a refused marker is an error, not an absent partition: {recorded:?}"
	);
}

/// A partition with no marker belongs to whoever holds the name: the account
/// reads and writes there, and its first write records the identifier.
#[tokio::test]
async fn a_partition_with_no_marker_belongs_to_whoever_holds_the_name() {
	let (backend, state) = mock().await;
	let alice = crate::storage::BlobAccount::new_with_id(
		"alice",
		Some(crate::directory_store::AccountId::new()),
	)
	.expect("alice");
	let blob_id = id("0019abab");

	backend
		.put(&alice, blob_id, "", b"mine")
		.await
		.expect("put");

	let read = backend.get(&alice, blob_id, "").await.expect("get");
	assert_eq!(read, Some(b"mine".to_vec()));
	assert!(
		state
			.lock()
			.unwrap()
			.objects
			.contains_key(&S3Backend::marker_key(&alice)),
		"the partition records the account it belongs to"
	);
}

/// A marker that is not text says nothing about the partition it names: it
/// cannot be told apart from another account's, so the partition is refused
/// and the refusal is an error.
#[tokio::test]
async fn a_marker_that_is_not_text_is_an_error_not_an_absent_partition() {
	let (backend, _state) = mock().await;
	let alice = crate::storage::BlobAccount::new_with_id(
		"alice",
		Some(crate::directory_store::AccountId::new()),
	)
	.expect("alice");
	let blob_id = id("001ababa");
	plant_marker(&backend, &alice, vec![0xff, 0xfe, 0xfd]).await;

	let read = backend.get(&alice, blob_id, "").await;
	assert!(
		read.is_err(),
		"a marker that is not text is an error: {read:?}"
	);

	let written = backend.put(&alice, blob_id, "", b"mine").await;
	assert!(
		written.is_err(),
		"a marker that is not text is an error: {written:?}"
	);

	let removed = backend.delete(&alice, blob_id, "").await;
	assert!(
		removed.is_err(),
		"a marker that is not text is an error: {removed:?}"
	);
}

/// A marker longer than a marker is not one: an object that long says
/// nothing about the partition it names, and the partition is refused.
#[tokio::test]
async fn a_marker_longer_than_a_marker_is_an_error() {
	let (backend, _state) = mock().await;
	let alice = crate::storage::BlobAccount::new_with_id(
		"alice",
		Some(crate::directory_store::AccountId::new()),
	)
	.expect("alice");
	let blob_id = id("001babab");
	let too_long = vec![b'a'; crate::storage::blob_backend::MAX_MARKER as usize + 1];
	plant_marker(&backend, &alice, too_long).await;

	let read = backend.get(&alice, blob_id, "").await;
	assert!(
		read.is_err(),
		"a marker longer than a marker is an error: {read:?}"
	);
}

/// The removal of an account clears its partition only when the partition
/// belongs to it. The shared pool is not that partition's: the blobs there
/// whose `.owner` names the account are the account's own, and go even when
/// the partition records another account's identifier.
#[tokio::test]
async fn a_purge_of_a_foreign_partition_still_removes_the_shared_blobs_it_owns() {
	let earlier = crate::directory_store::AccountId::new();
	let later = crate::directory_store::AccountId::new();
	let owner = crate::storage::BlobAccount::new_with_id("alice", Some(earlier)).expect("alice");
	let other = crate::storage::BlobAccount::new_with_id("alice", Some(later)).expect("alice");
	let shared = id("001cacac");
	let theirs = id("001dbdbd");
	let (backend, state) = mock().await;

	// The partition records the identifier of the account that wrote it, and
	// the blob of that account sits in it.
	plant_marker(&backend, &owner, format!("{earlier}\n").into_bytes()).await;
	S3Backend::put_key(
		backend.inner.clone(),
		format!("accounts/alice/{theirs}"),
		b"theirs".to_vec(),
	)
	.await
	.expect("the blob of the partition");
	// A blob of the shared pool, whose `.owner` names the account.
	S3Backend::put_key(backend.inner.clone(), shared.to_string(), b"mine".to_vec())
		.await
		.expect("the shared blob");
	S3Backend::put_key(
		backend.inner.clone(),
		format!("{shared}.owner"),
		b"alice".to_vec(),
	)
	.await
	.expect("the owner of the shared blob");

	let removed = backend.purge_account(&other).await.expect("purge");

	assert_eq!(removed, 1, "the shared blob is the account's own");
	let objects = state.lock().unwrap();
	assert!(
		!objects.objects.contains_key(&shared.to_string()),
		"the shared blob is gone"
	);
	assert!(
		objects
			.objects
			.contains_key(&format!("accounts/alice/{theirs}")),
		"the partition of the other account is left alone"
	);
}

/// The usage of an account counts the blobs of its own partition only: a
/// partition that records another account's identifier counts for nobody
/// else.
#[tokio::test]
async fn the_usage_of_an_account_leaves_out_a_partition_of_another_one() {
	let (backend, _state) = mock().await;
	let blob_id = id("0019cdcd");
	let earlier = crate::directory_store::AccountId::new();
	let later = crate::directory_store::AccountId::new();
	let owner = crate::storage::BlobAccount::new_with_id("bob", Some(earlier)).expect("bob");
	let other = crate::storage::BlobAccount::new_with_id("bob", Some(later)).expect("bob");
	backend
		.put(&owner, blob_id, "", b"mine")
		.await
		.expect("put");

	let counted = backend.account_blobs(&other).await.expect("listing");
	assert!(counted.is_empty(), "{counted:?}");
	let own = backend.account_blobs(&owner).await.expect("listing");
	assert_eq!(own.len(), 1);
}

/// An account that holds no identifier is refused a malformed marker too.
#[tokio::test]
async fn a_malformed_marker_is_an_error_for_an_account_without_identifier() {
	let (backend, _state) = mock().await;
	let alice = crate::storage::BlobAccount::new("alice").expect("alice");
	plant_marker(&backend, &alice, b"not an identifier".to_vec()).await;

	let recorded = S3Backend::partition_id(&backend.inner, &alice).await;
	assert!(recorded.is_err(), "{recorded:?}");
	let read = backend.get(&alice, id("001eabab"), "").await;
	assert!(read.is_err(), "{read:?}");
}

#[tokio::test]
async fn a_read_and_a_removal_under_a_foreign_marker_list_nothing() {
	let (backend, state) = mock().await;
	let alice =
		crate::storage::BlobAccount::new_with_id("alice", Some(AccountId::new())).expect("alice");
	plant_marker(
		&backend,
		&alice,
		format!("{}\n", AccountId::new()).into_bytes(),
	)
	.await;
	let blob_id = id("0050abab");

	assert_eq!(backend.get(&alice, blob_id, "").await.expect("get"), None);
	backend.delete(&alice, blob_id, "").await.expect("delete");

	assert_eq!(state.lock().unwrap().listings, 0);
}

/// An upload over the marker of another account is refused whether or not the
/// partition holds anything, and nothing is listed to decide it.
#[tokio::test]
async fn an_upload_over_a_foreign_marker_is_refused_empty_partition_or_not() {
	for held in [false, true] {
		let (backend, state) = mock().await;
		let alice = crate::storage::BlobAccount::new_with_id("alice", Some(AccountId::new()))
			.expect("alice");
		let recorded = format!("{}\n", AccountId::new()).into_bytes();
		plant_marker(&backend, &alice, recorded.clone()).await;
		if held {
			let key = format!("accounts/alice/{}", id("0051abab"));
			S3Backend::put_key(backend.inner.clone(), key, b"theirs".to_vec())
				.await
				.expect("the object is planted");
		}
		let before = state.lock().unwrap().objects.len();

		let put = backend.put(&alice, id("0054abab"), "", b"new").await;

		assert!(put.is_err(), "held {held}: {put:?}");
		let state = state.lock().unwrap();
		assert_eq!(state.objects.len(), before, "held {held}");
		assert_eq!(
			state.objects[&S3Backend::marker_key(&alice)].bytes,
			recorded
		);
		assert_eq!(state.listings, 0, "held {held}");
	}
}

/// The marker is replaced only while it still records the identifier the
/// caller retired.
#[tokio::test]
async fn a_marker_that_changed_since_it_was_judged_is_not_replaced() {
	let (backend, _state) = mock().await;
	let written = AccountId::new();
	let present = AccountId::new();
	let alice = crate::storage::BlobAccount::new_with_id("alice", Some(present)).expect("alice");
	plant_marker(&backend, &alice, format!("{written}\n").into_bytes()).await;

	let replaced = S3Backend::replace_marker(&backend.inner, &alice, AccountId::new()).await;
	assert!(!replaced.expect("replace"));
	let standing = S3Backend::partition_id(&backend.inner, &alice).await;
	assert_eq!(standing.expect("marker"), Some(written));

	let replaced = S3Backend::replace_marker(&backend.inner, &alice, written).await;
	assert!(replaced.expect("replace"));
	let standing = S3Backend::partition_id(&backend.inner, &alice).await;
	assert_eq!(standing.expect("marker"), Some(present));
}

/// Every request of one operation is answered in less than the budget, and
/// all of them together in more: the operation ends at the budget.
#[tokio::test]
async fn an_operation_of_several_slow_requests_ends_within_one_budget() {
	let pause = std::time::Duration::from_millis(400);
	let app = axum::Router::new().fallback(move || async move {
		tokio::time::sleep(pause).await;
		axum::http::StatusCode::NOT_FOUND
	});
	let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
	let addr = listener.local_addr().unwrap();
	tokio::spawn(async move {
		let _ = axum::serve(listener, app).await;
	});
	let backend = S3Backend::with_limits(
		format!("http://{addr}"),
		"mail".to_string(),
		"us-east-1".to_string(),
		"key".to_string(),
		"secret".to_string(),
		super::limits::Limits {
			total: std::time::Duration::from_secs(1),
			..super::limits::Limits::DEFAULT
		},
	);
	let alice =
		crate::storage::BlobAccount::new_with_id("alice", Some(AccountId::new())).expect("alice");

	let read = backend.get(&alice, id("0055abab"), "").await;

	assert!(
		matches!(&read, Err(BlobError::Remote(message)) if message.contains("in time")),
		"{read:?}"
	);
}
