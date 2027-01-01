//! Ownership of the bucket: a shared object that another holder of the name
//! recorded is neither read nor removed; the pass that records identifiers
//! writes what is missing once; a failed listing writes nothing; the identifier
//! object is never listed as a blob.

use super::base::{id, mock};
use super::*;
use crate::directory_store::AccountId;

/// Plant an object of the bucket as an older version wrote it.
async fn plant(backend: &S3Backend, key: String, bytes: &[u8]) {
	S3Backend::put_key(backend.inner.clone(), key, bytes.to_vec())
		.await
		.expect("the object is planted");
}

/// Plant a shared blob: its payload and its `.owner` object, naming `owner`.
async fn plant_shared(backend: &S3Backend, blob_id: Uuid, owner: &str) {
	plant(backend, format!("{blob_id}"), b"legacy").await;
	plant(backend, format!("{blob_id}.owner"), owner.as_bytes()).await;
}

fn holder(id: AccountId) -> crate::storage::BlobAccount {
	crate::storage::BlobAccount::new_with_id("alice", Some(id)).expect("alice")
}

#[tokio::test]
async fn shared_owner_objects_migrate_idempotently() {
	let (backend, state) = mock().await;
	let blob_id = id("0021abab");
	plant_shared(&backend, blob_id, "alice").await;
	let alice = AccountId::new();
	let accounts = [("alice".to_string(), alice)];
	let before = state.lock().unwrap().objects.len();

	let first = backend.fill_account_ids(&accounts).await.expect("first");
	let after_first = state.lock().unwrap().objects.len();
	let second = backend.fill_account_ids(&accounts).await.expect("second");

	assert_eq!(first, 1);
	assert_eq!(second, 0);
	assert_eq!(
		after_first,
		before + 1,
		"one identifier object, no payload moved"
	);
	assert_eq!(state.lock().unwrap().objects.len(), after_first);
	assert!(
		state
			.lock()
			.unwrap()
			.objects
			.contains_key(&format!("{blob_id}"))
	);
	let read = backend.get(&holder(alice), blob_id, "").await.expect("get");
	assert_eq!(read, Some(b"legacy".to_vec()));
}

#[tokio::test]
async fn foreign_shared_blob_is_neither_read_nor_deleted() {
	let (backend, state) = mock().await;
	let blob_id = id("0022abab");
	plant_shared(&backend, blob_id, "alice").await;
	let earlier = AccountId::new();
	let later = AccountId::new();
	backend
		.fill_account_ids(&[("alice".to_string(), earlier)])
		.await
		.expect("fill");

	let other = holder(later);
	state.lock().unwrap().calls.clear();
	assert_eq!(backend.get(&other, blob_id, "").await.expect("get"), None);
	let payload = ("GET".to_string(), format!("{blob_id}"));
	assert!(
		!state.lock().unwrap().calls.contains(&payload),
		"the object was downloaded before it was known to be another's"
	);
	// The holder's own read asks for that very key, so the absence above is
	// of the request that would have downloaded it.
	let read = backend.get(&holder(earlier), blob_id, "").await;
	assert_eq!(read.expect("get"), Some(b"legacy".to_vec()));
	assert!(state.lock().unwrap().calls.contains(&payload));
	backend.delete(&other, blob_id, "").await.expect("delete");
	assert_eq!(backend.purge_account(&other).await.expect("purge"), 0);

	assert!(
		state
			.lock()
			.unwrap()
			.objects
			.contains_key(&format!("{blob_id}")),
		"the payload of another holder stays"
	);
}

#[tokio::test]
async fn owner_migration_stops_on_failed_listing() {
	let (backend, state) = mock().await;
	let blob_id = id("0023abab");
	plant_shared(&backend, blob_id, "alice").await;
	state.lock().unwrap().fail_listing = true;
	let before = state.lock().unwrap().objects.len();

	let filled = backend
		.fill_account_ids(&[("alice".to_string(), AccountId::new())])
		.await;

	assert!(filled.is_err(), "{filled:?}");
	assert_eq!(state.lock().unwrap().objects.len(), before);
}

#[tokio::test]
async fn owner_migration_skips_an_object_it_may_not_read() {
	let (backend, state) = mock().await;
	let blob_id = id("002eabab");
	plant_shared(&backend, blob_id, "alice").await;
	state.lock().unwrap().forbid_bucket = true;
	let before = state.lock().unwrap().objects.len();

	let filled = backend
		.fill_account_ids(&[("alice".to_string(), AccountId::new())])
		.await;

	assert_eq!(filled.expect("the entry is skipped"), 0);
	assert_eq!(
		state.lock().unwrap().objects.len(),
		before,
		"nothing is guessed"
	);
}

#[tokio::test]
async fn a_foreign_owner_object_is_not_written_over() {
	let (backend, state) = mock().await;
	let blob_id = id("0024abab");
	plant_shared(&backend, blob_id, "alice").await;
	let kept = AccountId::new();
	let other = AccountId::new();
	plant(
		&backend,
		format!("{blob_id}.owner-id"),
		format!("{kept}\n").as_bytes(),
	)
	.await;
	let before = state.lock().unwrap().objects.len();

	let filled = backend
		.fill_account_ids(&[("alice".to_string(), other)])
		.await
		.expect("fill");

	assert_eq!(filled, 0);
	assert_eq!(state.lock().unwrap().objects.len(), before);
	let read = backend.get(&holder(other), blob_id, "").await.expect("get");
	assert_eq!(read, None, "the blob belongs to the holder that kept it");
}

#[tokio::test]
async fn a_malformed_owner_object_is_an_error() {
	let (backend, _state) = mock().await;
	let blob_id = id("0025abab");
	plant_shared(&backend, blob_id, "alice").await;
	plant(&backend, format!("{blob_id}.owner-id"), b"garbage").await;
	let alice = AccountId::new();

	let filled = backend
		.fill_account_ids(&[("alice".to_string(), alice)])
		.await;
	let read = backend.get(&holder(alice), blob_id, "").await;

	assert_eq!(filled.expect("the entry is skipped"), 0);
	assert!(read.is_err());
}

#[tokio::test]
async fn an_entry_the_pass_cannot_record_does_not_stop_the_others() {
	let (backend, state) = mock().await;
	let bad = id("002babab");
	let good = id("002cabab");
	plant_shared(&backend, bad, "alice").await;
	plant(&backend, format!("{bad}.owner-id"), b"garbage").await;
	plant_shared(&backend, good, "alice").await;

	let filled = backend
		.fill_account_ids(&[("alice".to_string(), AccountId::new())])
		.await
		.expect("fill");

	assert_eq!(filled, 1);
	assert!(
		state
			.lock()
			.unwrap()
			.objects
			.contains_key(&format!("{good}.owner-id"))
	);
}

/// An entry that fails with the store no longer answering ends the pass.
#[tokio::test]
async fn the_pass_ends_when_the_store_stops_answering() {
	let (backend, state) = mock().await;
	plant_shared(&backend, id("002dabab"), "alice").await;
	{
		let mut s = state.lock().unwrap();
		s.forbid_bucket = true;
		s.fail_after_listing = true;
	}

	let filled = backend
		.fill_account_ids(&[("alice".to_string(), AccountId::new())])
		.await;

	assert!(filled.is_err(), "{filled:?}");
}

#[tokio::test]
async fn the_owner_object_goes_with_the_blob_and_is_not_listed() {
	let (backend, state) = mock().await;
	let blob_id = id("0026abab");
	plant_shared(&backend, blob_id, "alice").await;
	let alice = AccountId::new();
	backend
		.fill_account_ids(&[("alice".to_string(), alice)])
		.await
		.expect("fill");

	assert_eq!(backend.list().await.expect("list"), vec![blob_id]);
	let purged = backend.purge_account(&holder(alice)).await.expect("purge");

	assert_eq!(purged, 1);
	let guard = state.lock().unwrap();
	assert!(!guard.objects.contains_key(&format!("{blob_id}")));
	assert!(!guard.objects.contains_key(&format!("{blob_id}.owner")));
	assert!(!guard.objects.contains_key(&format!("{blob_id}.owner-id")));
}

#[tokio::test]
async fn a_partition_without_marker_gets_one_once() {
	let (backend, state) = mock().await;
	let blob_id = id("0027abab");
	let unclaimed = crate::storage::BlobAccount::new("alice").expect("alice");
	backend
		.put(&unclaimed, blob_id, "", b"partitioned")
		.await
		.expect("put");
	let alice = AccountId::new();
	let accounts = [("alice".to_string(), alice)];

	let first = backend.fill_account_ids(&accounts).await.expect("first");
	let second = backend.fill_account_ids(&accounts).await.expect("second");

	assert_eq!(first, 1);
	assert_eq!(second, 0);
	assert!(
		state
			.lock()
			.unwrap()
			.objects
			.contains_key("accounts/alice/account.id"),
		"the partition records its holder"
	);
}

/// What an older release stored under the bucket name is given its holder, and
/// a later holder of the name neither reads nor removes it.
#[tokio::test]
async fn a_shared_blob_under_the_bucket_name_is_filled_and_kept_from_a_later_holder() {
	let (backend, _state) = mock().await;
	let blob_id = id("0028abab");
	plant(&backend, format!("mail/{blob_id}"), b"legacy").await;
	plant(&backend, format!("mail/{blob_id}.owner"), b"alice").await;
	let earlier = AccountId::new();

	let filled = backend
		.fill_account_ids(&[("alice".to_string(), earlier)])
		.await
		.expect("fill");

	assert_eq!(filled, 1);
	let other = holder(AccountId::new());
	assert_eq!(backend.get(&other, blob_id, "").await.expect("get"), None);
	let read = backend
		.get(&holder(earlier), blob_id, "")
		.await
		.expect("get");
	assert_eq!(read, Some(b"legacy".to_vec()));
}

#[tokio::test]
async fn a_purge_removes_what_an_older_release_stored_under_the_bucket_name() {
	let (backend, state) = mock().await;
	let partitioned = id("0029abab");
	let shared = id("002aabab");
	plant(
		&backend,
		format!("mail/accounts/alice/{partitioned}"),
		b"mine",
	)
	.await;
	plant(&backend, format!("mail/{shared}"), b"mine").await;
	plant(&backend, format!("mail/{shared}.owner"), b"alice").await;

	let purged = backend
		.purge_account(&holder(AccountId::new()))
		.await
		.expect("purge");

	assert_eq!(purged, 2);
	assert!(state.lock().unwrap().objects.is_empty());
}

/// An object that records no identifier is its recorded name's alone, and one
/// that records no owner is nobody's.
#[tokio::test]
async fn a_shared_blob_without_identifier_is_not_served_under_another_name() {
	let (backend, state) = mock().await;
	let owned = id("002babab");
	let unowned = id("002cabab");
	plant_shared(&backend, owned, "alice").await;
	plant(&backend, format!("{unowned}"), b"unowned").await;

	for bob in [
		crate::storage::BlobAccount::new_with_id("bob", Some(AccountId::new())).expect("bob"),
		crate::storage::BlobAccount::new("bob").expect("bob"),
	] {
		assert_eq!(backend.get(&bob, owned, "").await.expect("get"), None);
		backend.delete(&bob, owned, "").await.expect("delete");
	}
	let read = backend.get(&holder(AccountId::new()), unowned, "").await;

	assert_eq!(read.expect("get"), None);
	assert!(
		state
			.lock()
			.unwrap()
			.objects
			.contains_key(&format!("{owned}")),
		"another name removes nothing"
	);
}

/// With a bucket named `accounts`, the current keys of the account `accounts`
/// start like keys an older release wrote: the purge removes both forms.
#[tokio::test]
async fn a_purge_in_a_bucket_named_accounts_removes_the_account_named_accounts() {
	let (mail, state) = mock().await;
	let backend = S3Backend::new(
		mail.inner.endpoint.clone(),
		"accounts".into(),
		"us-east-1".into(),
		"AKID".into(),
		Uuid::now_v7().to_string(),
	);
	let current = id("002dabab");
	let older = id("002eabab");
	plant(&backend, format!("accounts/accounts/{current}"), b"mine").await;
	plant(
		&backend,
		format!("accounts/accounts/accounts/{older}"),
		b"mine",
	)
	.await;
	let account = crate::storage::BlobAccount::new("accounts").expect("name");

	let purged = backend.purge_account(&account).await.expect("purge");

	assert_eq!(purged, 2);
	assert!(state.lock().unwrap().objects.is_empty());
}

#[tokio::test]
async fn a_record_longer_than_it_is_compared_is_not_read_whole() {
	let (backend, _) = mock().await;
	let blob_id = id("002fabab");
	let long = vec![b'a'; 64 * 1024];
	plant(&backend, format!("accounts/alice/{blob_id}.owner"), &long).await;
	plant(
		&backend,
		format!("accounts/alice/{blob_id}.owner-id"),
		&long,
	)
	.await;
	let alice = holder(AccountId::new());

	for (suffix, cap) in [(".owner", 1024), (".owner-id", 128)] {
		let read = backend.get(&alice, blob_id, suffix).await.expect("get");
		assert_eq!(read.map(|bytes| bytes.len()), Some(cap + 1), "{suffix}");
	}
}

/// The fill writes a record and finds the blob purged under it: the record does
/// not stay.
#[tokio::test]
async fn a_record_filled_beside_a_purge_is_taken_back() {
	let (backend, state) = mock().await;
	let blob_id = id("0030abab");
	plant_shared(&backend, blob_id, "alice").await;
	state.lock().unwrap().gone_with_owner_id =
		vec![format!("{blob_id}"), format!("{blob_id}.owner")];
	let accounts = [("alice".to_string(), AccountId::new())];

	let written = backend.fill_account_ids(&accounts).await.expect("fill");

	assert_eq!(written, 0);
	assert!(state.lock().unwrap().objects.is_empty());
}

/// The fill records the holder of a blob stored under the bucket name beside
/// it: the purge judges by that record and takes it with the blob.
#[tokio::test]
async fn a_purge_takes_the_record_filled_for_a_blob_under_the_bucket_name() {
	let (backend, state) = mock().await;
	let blob_id = id("0031abab");
	plant(&backend, format!("mail/{blob_id}"), b"legacy").await;
	plant(&backend, format!("mail/{blob_id}.owner"), b"alice").await;
	let alice = AccountId::new();
	let accounts = [("alice".to_string(), alice)];
	assert_eq!(backend.fill_account_ids(&accounts).await.expect("fill"), 1);
	let record = format!("mail/{blob_id}.owner-id");
	assert!(state.lock().unwrap().objects.contains_key(&record));

	let later = backend.purge_account(&holder(AccountId::new())).await;
	assert_eq!(later.expect("purge"), 0);
	assert_eq!(state.lock().unwrap().objects.len(), 3);
	let purged = backend.purge_account(&holder(alice)).await;

	assert_eq!(purged.expect("purge"), 1);
	assert!(state.lock().unwrap().objects.is_empty());
}

/// A record at the root with no blob of its own there says nothing of the
/// blob stored under the bucket name: that one is judged by its own records,
/// and the record at the root stays.
#[tokio::test]
async fn a_record_at_the_root_does_not_decide_for_a_blob_under_the_bucket_name() {
	let (backend, state) = mock().await;
	let blob_id = id("0032abab");
	plant(&backend, format!("mail/{blob_id}"), b"legacy").await;
	plant(&backend, format!("mail/{blob_id}.owner"), b"alice").await;
	let record = format!("{blob_id}.owner-id");
	let other = format!("{}\n", AccountId::new());
	plant(&backend, record.clone(), other.as_bytes()).await;
	let alice = holder(AccountId::new());

	let read = backend.get(&alice, blob_id, "").await.expect("get");
	assert_eq!(read.as_deref(), Some(b"legacy".as_slice()));
	let purged = backend.purge_account(&alice).await;

	assert_eq!(purged.expect("purge"), 1);
	let objects = &state.lock().unwrap().objects;
	assert_eq!(objects.keys().collect::<Vec<_>>(), [&record]);
}

/// A purge that fails at any of its removals is finished by the next one.
#[tokio::test]
async fn a_purge_cut_at_any_removal_is_finished_by_the_next() {
	for suffix in ["", ".type", ".owner-id", ".owner"] {
		let (backend, state) = mock().await;
		let blob_id = id("0033abab");
		let alice = AccountId::new();
		plant_shared(&backend, blob_id, "alice").await;
		plant(&backend, format!("{blob_id}.type"), b"text/plain").await;
		let record = format!("{alice}\n");
		plant(&backend, format!("{blob_id}.owner-id"), record.as_bytes()).await;
		state.lock().unwrap().fail_delete_of = Some(format!("{blob_id}{suffix}"));
		assert!(backend.purge_account(&holder(alice)).await.is_err());
		state.lock().unwrap().fail_delete_of = None;

		let purged = backend.purge_account(&holder(alice)).await;

		assert_eq!(purged.expect("purge"), 1, "cut at {suffix:?}");
		assert!(
			state.lock().unwrap().objects.is_empty(),
			"cut at {suffix:?}"
		);
	}
}

/// A record is read to the length asked for, whatever the chunk holds.
#[tokio::test]
async fn a_prefix_keeps_no_more_than_was_asked() {
	let chunk = vec![7u8; 1024 * 1024];
	let response = reqwest::Response::from(axum::http::Response::new(chunk));

	let read = super::super::limits::read_prefix(response, 129)
		.await
		.expect("read");

	assert_eq!(read.len(), 129);
	assert!(read.capacity() < 1024);
}

/// A blob that records an identifier is neither read nor removed by an account
/// that has none, whatever its `.owner` names.
#[tokio::test]
async fn a_recorded_blob_is_not_for_an_account_without_identifier() {
	let (backend, state) = mock().await;
	let blob_id = id("0034abab");
	plant_shared(&backend, blob_id, "alice").await;
	let record = format!("{blob_id}.owner-id");
	let other = format!("{}\n", AccountId::new());
	plant(&backend, record.clone(), other.as_bytes()).await;
	let account = crate::storage::BlobAccount::new_with_id("alice", None).expect("alice");

	let read = backend.get(&account, blob_id, "").await.expect("get");
	let purged = backend.purge_account(&account).await.expect("purge");

	assert_eq!(read, None);
	assert_eq!(purged, 0);
	assert_eq!(state.lock().unwrap().objects.len(), 3);

	state.lock().unwrap().objects.remove(&record);
	let read = backend.get(&account, blob_id, "").await.expect("get");
	let purged = backend.purge_account(&account).await.expect("purge");

	assert_eq!(read.as_deref(), Some(b"legacy".as_slice()));
	assert_eq!(purged, 1);
	assert!(state.lock().unwrap().objects.is_empty());
}

/// The record decides for an account that has no identifier too, though the
/// `.owner` object names it: the payload is not asked for.
#[tokio::test]
async fn a_recorded_blob_is_not_downloaded_for_an_account_without_identifier() {
	let (backend, state) = mock().await;
	let blob_id = id("0035abab");
	plant_shared(&backend, blob_id, "alice").await;
	let other = format!("{}\n", AccountId::new());
	plant(&backend, format!("{blob_id}.owner-id"), other.as_bytes()).await;
	let account = crate::storage::BlobAccount::new("alice").expect("alice");
	state.lock().unwrap().calls.clear();

	let read = backend.get(&account, blob_id, "").await.expect("get");

	assert_eq!(read, None);
	let calls = state.lock().unwrap().calls.clone();
	for key in [format!("{blob_id}"), format!("mail/{blob_id}")] {
		assert!(!calls.contains(&("GET".to_string(), key)), "{calls:?}");
	}
}
