//! Addressing: the bucket is named in the path only, so S3 stores and lists
//! each object under its own key, and what an older release stored under the
//! bucket name is still read, and is removed by a delete.

use super::base::{id, mock};
use super::*;

fn account(name: &str) -> crate::storage::BlobAccount {
	crate::storage::BlobAccount::new(name).expect("account")
}

#[tokio::test]
async fn a_blob_is_stored_under_its_own_key_not_under_the_bucket_name() {
	let (backend, state) = mock().await;
	let blob_id = id("0010aabb");
	backend
		.put(&account("alice"), blob_id, "", b"bytes")
		.await
		.expect("put");
	let keys: Vec<String> = state.lock().unwrap().objects.keys().cloned().collect();
	assert_eq!(keys, vec![format!("accounts/alice/{blob_id}")]);
}

#[tokio::test]
async fn a_listing_returns_the_blobs_that_were_put() {
	let (backend, _state) = mock().await;
	let blob_id = id("0011aabb");
	backend
		.put(&account("alice"), blob_id, "", b"bytes")
		.await
		.expect("put");
	assert_eq!(backend.list().await.expect("list"), vec![blob_id]);
}

#[tokio::test]
async fn a_blob_an_older_release_stored_under_the_bucket_name_is_still_read() {
	let (backend, _state) = mock().await;
	let blob_id = id("0012aabb");
	let alice = account("alice");
	// The key an older release wrote: the bucket name leads it.
	let legacy = format!("mail/{}", S3Backend::key(&alice, blob_id, ""));
	S3Backend::put_key(backend.inner.clone(), legacy, b"old".to_vec())
		.await
		.expect("planted");
	let read = backend.get(&alice, blob_id, "").await.expect("get");
	assert_eq!(read, Some(b"old".to_vec()));
}

#[tokio::test]
async fn a_delete_removes_the_copy_an_older_release_stored_too() {
	let (backend, state) = mock().await;
	let blob_id = id("0013aabb");
	let alice = account("alice");
	let legacy = format!("mail/{}", S3Backend::key(&alice, blob_id, ""));
	S3Backend::put_key(backend.inner.clone(), legacy.clone(), b"old".to_vec())
		.await
		.expect("planted");
	backend.delete(&alice, blob_id, "").await.expect("delete");
	assert!(!state.lock().unwrap().objects.contains_key(&legacy));
	assert_eq!(backend.get(&alice, blob_id, "").await.expect("get"), None);
}

/// A marker an older release stored under the bucket name still says whose
/// the partition is: a later account with the name is refused what it holds.
#[tokio::test]
async fn a_marker_an_older_release_stored_keeps_the_partition_from_a_later_account() {
	let (backend, _state) = mock().await;
	let blob_id = id("0014aabb");
	let earlier = crate::directory_store::AccountId::new();
	let later = crate::directory_store::AccountId::new();
	let owner = crate::storage::BlobAccount::new_with_id("alice", Some(earlier)).expect("alice");
	let other = crate::storage::BlobAccount::new_with_id("alice", Some(later)).expect("alice");
	let legacy_marker = format!("mail/{}", S3Backend::marker_key(&owner));
	S3Backend::put_key(
		backend.inner.clone(),
		legacy_marker,
		format!("{earlier}\n").into_bytes(),
	)
	.await
	.expect("marker planted");
	let legacy_blob = format!("mail/{}", S3Backend::key(&owner, blob_id, ""));
	S3Backend::put_key(backend.inner.clone(), legacy_blob, b"mine".to_vec())
		.await
		.expect("blob planted");
	assert_eq!(backend.get(&other, blob_id, "").await.expect("get"), None);
	assert_eq!(
		backend.get(&owner, blob_id, "").await.expect("get"),
		Some(b"mine".to_vec())
	);
}

/// Store `bytes` under `key` as it is, the way an older release wrote it.
async fn plant(backend: &S3Backend, key: String, bytes: &[u8]) {
	S3Backend::put_key(backend.inner.clone(), key, bytes.to_vec())
		.await
		.expect("planted");
}

/// The purge of an account removes its blobs under both names, and leaves
/// another account's blobs under both names, including a shared id that is
/// stored twice with two owners.
#[tokio::test]
async fn a_purge_removes_the_copies_an_older_release_stored_under_the_bucket_name() {
	let (backend, state) = mock().await;
	let alice = account("alice");
	let current = id("0018aabb");
	let legacy_partition = id("0019aabb");
	let shared = id("001aaabb");
	let legacy_shared = id("001baabb");
	let bob_partition = id("001caabb");
	let bob_shared = id("001daabb");
	let both = id("001eaabb");
	backend
		.put(&alice, current, "", b"current")
		.await
		.expect("put");
	plant(
		&backend,
		format!("mail/accounts/alice/{legacy_partition}"),
		b"old",
	)
	.await;
	plant(&backend, format!("{shared}.owner"), b"alice").await;
	plant(&backend, shared.to_string(), b"shared").await;
	plant(&backend, format!("mail/{legacy_shared}.owner"), b"alice").await;
	plant(
		&backend,
		format!("mail/{legacy_shared}.type"),
		b"text/plain",
	)
	.await;
	plant(&backend, format!("mail/{legacy_shared}"), b"old shared").await;
	plant(
		&backend,
		format!("mail/accounts/bob/{bob_partition}"),
		b"bob",
	)
	.await;
	plant(&backend, format!("mail/{bob_shared}.owner"), b"bob").await;
	plant(&backend, format!("mail/{bob_shared}"), b"bob shared").await;
	plant(&backend, format!("{both}.owner"), b"bob").await;
	plant(&backend, both.to_string(), b"bob current").await;
	plant(&backend, format!("mail/{both}.owner"), b"alice").await;
	plant(&backend, format!("mail/{both}"), b"alice old").await;

	let removed = backend.purge_account(&alice).await.expect("purge");

	// Two payloads of the partition and three shared blobs owned by alice.
	assert_eq!(removed, 5);
	let objects = state.lock().unwrap();
	for gone in [
		format!("accounts/alice/{current}"),
		format!("mail/accounts/alice/{legacy_partition}"),
		format!("{shared}.owner"),
		shared.to_string(),
		format!("mail/{legacy_shared}.owner"),
		format!("mail/{legacy_shared}.type"),
		format!("mail/{legacy_shared}"),
		format!("mail/{both}.owner"),
		format!("mail/{both}"),
	] {
		assert!(!objects.objects.contains_key(&gone), "{gone} is gone");
	}
	for kept in [
		format!("mail/accounts/bob/{bob_partition}"),
		format!("mail/{bob_shared}.owner"),
		format!("mail/{bob_shared}"),
		format!("{both}.owner"),
		both.to_string(),
	] {
		assert!(objects.objects.contains_key(&kept), "{kept} is kept");
	}
}

/// A shared blob an older release stored under the bucket name, owned by the
/// account, is read before the purge and not read after it.
#[tokio::test]
async fn a_purged_accounts_shared_copy_under_the_bucket_name_is_not_read() {
	let (backend, _state) = mock().await;
	let blob_id = id("0020aabb");
	let alice = account("alice");
	plant(&backend, format!("mail/{blob_id}.owner"), b"alice").await;
	plant(&backend, format!("mail/{blob_id}"), b"old").await;
	assert_eq!(
		backend.get(&alice, blob_id, "").await.expect("get"),
		Some(b"old".to_vec())
	);

	backend.purge_account(&alice).await.expect("purge");

	assert_eq!(backend.get(&alice, blob_id, "").await.expect("get"), None);
}

/// The purge of one account leaves the copy another account stored under the
/// bucket name, though the same id is owned by the purged account at the root;
/// the other account's purge then removes that copy.
#[tokio::test]
async fn a_purge_of_one_account_keeps_the_copy_another_account_stored_under_the_bucket_name() {
	let (backend, state) = mock().await;
	let blob_id = id("001faabb");
	let alice = account("alice");
	let bob = account("bob");
	plant(&backend, format!("{blob_id}.owner"), b"bob").await;
	plant(&backend, blob_id.to_string(), b"bob current").await;
	plant(&backend, format!("mail/{blob_id}.owner"), b"alice").await;
	plant(&backend, format!("mail/{blob_id}"), b"alice old").await;

	let removed = backend.purge_account(&bob).await.expect("purge bob");

	assert_eq!(removed, 1);
	{
		let objects = state.lock().unwrap();
		assert!(!objects.objects.contains_key(&format!("{blob_id}.owner")));
		assert!(!objects.objects.contains_key(&blob_id.to_string()));
		assert!(
			objects
				.objects
				.contains_key(&format!("mail/{blob_id}.owner"))
		);
		assert!(objects.objects.contains_key(&format!("mail/{blob_id}")));
	}

	let removed = backend.purge_account(&alice).await.expect("purge alice");

	assert_eq!(removed, 1);
	let objects = state.lock().unwrap();
	assert!(
		!objects
			.objects
			.contains_key(&format!("mail/{blob_id}.owner"))
	);
	assert!(!objects.objects.contains_key(&format!("mail/{blob_id}")));
}

/// A shared blob whose id is spelled in capitals is judged and removed under
/// that spelling, as the lowercase one is.
#[tokio::test]
async fn a_purge_removes_the_uppercase_spelled_shared_blob_too() {
	let (backend, state) = mock().await;
	let blob_id = id("0021aabb");
	let upper = blob_id.to_string().to_uppercase();
	let alice = account("alice");
	plant(&backend, format!("{blob_id}.owner"), b"alice").await;
	plant(&backend, blob_id.to_string(), b"lower").await;
	plant(&backend, format!("{upper}.owner"), b"alice").await;
	plant(&backend, upper.clone(), b"upper").await;

	let removed = backend.purge_account(&alice).await.expect("purge");

	assert_eq!(removed, 2);
	let objects = state.lock().unwrap();
	for gone in [
		format!("{blob_id}.owner"),
		blob_id.to_string(),
		format!("{upper}.owner"),
		upper,
	] {
		assert!(!objects.objects.contains_key(&gone), "{gone} is gone");
	}
}

/// The signed `host:` value is the authority of the endpoint: the bucket is
/// named in the path, never in the host.
#[test]
fn the_signed_host_is_the_authority_of_the_endpoint() {
	let cases = [
		("http://127.0.0.1:9000", "127.0.0.1:9000"),
		("http://127.0.0.1:9000/", "127.0.0.1:9000"),
		("https://s3.example.org", "s3.example.org"),
	];
	for (endpoint, host) in cases {
		let backend = S3Backend::new(
			endpoint.to_string(),
			"mail".to_string(),
			"us-east-1".to_string(),
			"AKID".to_string(),
			uuid::Uuid::now_v7().to_string(),
		);
		assert_eq!(S3Backend::host_header(&backend.inner), host, "{endpoint}");
	}
}
