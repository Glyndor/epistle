//! The storage quota with the blobs in a bucket: what an upload is checked
//! against is the ledger the listing of the store builds.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use tower::ServiceExt;

use super::base::{Shared, StoredObject, id, mock};
use crate::api::jmap::blob_path;
use crate::api::{ApiState, router};
use crate::storage::blob_usage::{accounts_with_ledger, correct, known_bytes, record};
use crate::storage::lock::FileLock;
use crate::storage::{BlobAccount, BlobBackend, FsBackend, FsSpool};
use crate::test_support::fixtures;

/// Room for one upload of [`SIZE`] bytes and not for two.
const QUOTA: u64 = 150;
const SIZE: usize = 80;

fn alice() -> BlobAccount {
	BlobAccount::new("alice").expect("alice")
}

fn state(dir: &std::path::Path, backend: Arc<dyn BlobBackend>, quota: u64) -> ApiState {
	std::fs::create_dir_all(dir.join("accounts").join("alice")).expect("mkdir");
	let account = crate::config::Account {
		send: None,
		receive: None,
		display_name: None,
		name: "alice".to_string(),
		addresses: vec!["alice@example.org".to_string()],
		password_hash: Some("$argon2id$secret".to_string()),
		catch_all: Vec::new(),
		quota_bytes: None,
		forward: Vec::new(),
		forward_keep_local: true,
		allowed_protocols: None,
	};
	let domains = vec!["example.org".to_string()];
	let store = Arc::new(
		crate::directory_store::AccountStore::open(
			dir,
			domains.clone(),
			HashMap::new(),
			vec![account],
		)
		.expect("open store"),
	);
	ApiState::new(
		&crate::smtp::auth::tests::base::hash(fixtures::api_token()),
		dir.to_path_buf(),
		domains,
		store.clone(),
		FsSpool::open(dir).expect("open spool"),
	)
	.with_directory(store.handle())
	.with_quota(quota)
	.with_blob_backend(backend)
}

async fn upload(app: &Router) -> StatusCode {
	let request = Request::builder()
		.method("POST")
		.uri("/jmap/upload/alice")
		.header(
			header::AUTHORIZATION,
			format!("Bearer {}", fixtures::api_token()),
		)
		.header(header::CONTENT_TYPE, "application/octet-stream")
		.body(Body::from(vec![1u8; SIZE]))
		.expect("request");
	app.clone()
		.oneshot(request)
		.await
		.expect("response")
		.status()
}

/// Put a payload of `bytes` bytes of alice's in the bucket, and give its key.
fn plant(bucket: &Shared, tail: &str, bytes: usize) -> String {
	let key = format!("accounts/alice/{}", id(tail));
	bucket.lock().unwrap().objects.insert(
		key.clone(),
		StoredObject {
			bytes: vec![0; bytes],
		},
	);
	key
}

/// A server with a quota over a bucket, and both ends of it.
async fn server(dir: &std::path::Path) -> (Router, Arc<dyn BlobBackend>, Shared) {
	let (backend, bucket) = mock().await;
	let backend: Arc<dyn BlobBackend> = Arc::new(backend);
	let app = router(state(dir, Arc::clone(&backend), QUOTA));
	(app, backend, bucket)
}

#[tokio::test]
async fn an_upload_over_the_quota_of_a_bucket_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, _backend, _bucket) = server(dir.path()).await;

	assert_eq!(upload(&app).await, StatusCode::OK);
	assert_eq!(upload(&app).await, StatusCode::INSUFFICIENT_STORAGE);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn of_two_uploads_at_once_to_a_bucket_one_fits() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, _backend, _bucket) = server(dir.path()).await;

	let (first, second) = tokio::join!(
		tokio::spawn({
			let app = app.clone();
			async move { upload(&app).await }
		}),
		tokio::spawn({
			let app = app.clone();
			async move { upload(&app).await }
		}),
	);

	let mut statuses = [first.expect("first"), second.expect("second")];
	statuses.sort();
	assert_eq!(statuses, [StatusCode::OK, StatusCode::INSUFFICIENT_STORAGE]);
}

#[tokio::test]
async fn a_blob_gone_from_the_bucket_is_taken_from_the_usage_at_the_next_listing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, backend, bucket) = server(dir.path()).await;
	let key = plant(&bucket, "a1", 100);
	assert_eq!(upload(&app).await, StatusCode::INSUFFICIENT_STORAGE);

	bucket.lock().unwrap().objects.remove(&key);
	correct(backend.as_ref(), dir.path(), &alice(), None)
		.await
		.expect("listing");

	assert_eq!(upload(&app).await, StatusCode::OK);
}

#[tokio::test]
async fn an_expired_blob_is_deleted_from_the_bucket_and_from_the_usage() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (backend, bucket) = mock().await;
	let state = state(dir.path(), Arc::new(backend), QUOTA);
	let app = router(state.clone());
	let old = plant(&bucket, "b1", 100);
	let fresh = plant(&bucket, "b2", 10);
	{
		let mut mock = bucket.lock().unwrap();
		mock.modified
			.insert(old.clone(), "2000-01-01T00:00:00.000Z".to_string());
		mock.modified
			.insert(fresh.clone(), "2999-01-01T00:00:00.000Z".to_string());
	}
	assert_eq!(upload(&app).await, StatusCode::INSUFFICIENT_STORAGE);

	let mut listed = HashMap::new();
	let ttl = Duration::from_secs(24 * 3600);
	crate::api::upkeep_remote_blobs(&state, ttl, &mut listed).await;

	{
		let mock = bucket.lock().unwrap();
		assert!(!mock.objects.contains_key(&old), "the old blob is deleted");
		assert!(mock.objects.contains_key(&fresh), "the fresh one stays");
	}
	assert_eq!(known_bytes(dir.path(), &alice()), 10);
	assert_eq!(upload(&app).await, StatusCode::OK);
}

#[tokio::test]
async fn a_listing_in_pages_counts_every_blob_and_its_sidecars() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (backend, bucket) = mock().await;
	bucket.lock().unwrap().page_size = 1;
	for tail in ["c1", "c2", "c3"] {
		let key = plant(&bucket, tail, 40);
		bucket
			.lock()
			.unwrap()
			.objects
			.insert(format!("{key}.type"), StoredObject { bytes: vec![0; 2] });
	}
	// The object an older release stored under the bucket name counts too,
	// and the blobs of another account do not.
	for key in [
		format!("mail/accounts/alice/{}", id("c4")),
		format!("accounts/bob/{}", id("c5")),
	] {
		bucket
			.lock()
			.unwrap()
			.objects
			.insert(key, StoredObject { bytes: vec![0; 7] });
	}

	correct(&backend, dir.path(), &alice(), None)
		.await
		.expect("listing");

	assert_eq!(known_bytes(dir.path(), &alice()), 3 * 42 + 7);
	assert!(bucket.lock().unwrap().listings >= 7, "one page a key");
}

#[tokio::test]
async fn a_listing_that_fails_does_not_lower_the_usage() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, backend, bucket) = server(dir.path()).await;
	plant(&bucket, "d1", 100);
	assert_eq!(upload(&app).await, StatusCode::INSUFFICIENT_STORAGE);

	bucket.lock().unwrap().fail_listing = true;
	let listed = correct(backend.as_ref(), dir.path(), &alice(), None).await;

	assert!(listed.is_err(), "{listed:?}");
	assert_eq!(known_bytes(dir.path(), &alice()), 100);
	assert_eq!(upload(&app).await, StatusCode::INSUFFICIENT_STORAGE);
}

#[tokio::test]
async fn an_upload_is_refused_for_now_when_the_first_listing_fails() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, _backend, bucket) = server(dir.path()).await;
	bucket.lock().unwrap().fail_listing = true;

	assert_eq!(upload(&app).await, StatusCode::SERVICE_UNAVAILABLE);
	assert_eq!(bucket.lock().unwrap().objects.len(), 0, "nothing stored");
}

#[tokio::test]
async fn an_upload_is_refused_for_now_when_the_first_listing_never_answers() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, _backend, bucket) = server(dir.path()).await;
	bucket.lock().unwrap().hang_listing = true;

	assert_eq!(upload(&app).await, StatusCode::SERVICE_UNAVAILABLE);
	assert_eq!(bucket.lock().unwrap().objects.len(), 0, "nothing stored");
}

#[tokio::test]
async fn a_ledger_lost_cut_or_of_another_account_is_built_again() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, _backend, bucket) = server(dir.path()).await;
	plant(&bucket, "e1", 100);
	assert_eq!(upload(&app).await, StatusCode::INSUFFICIENT_STORAGE);
	let ledger = dir.path().join("blobs/accounts/alice/remote-usage.json");

	std::fs::remove_file(&ledger).expect("lose the ledger");
	assert_eq!(upload(&app).await, StatusCode::INSUFFICIENT_STORAGE);

	std::fs::write(&ledger, b"{\"account\":\"al").expect("cut the ledger");
	assert_eq!(upload(&app).await, StatusCode::INSUFFICIENT_STORAGE);

	let other = serde_json::json!({
		"account": "bob", "id": null, "bytes": 0, "blobs": 0,
		"listed": true, "started": 1, "applied": 1, "pending": {},
	});
	std::fs::write(&ledger, other.to_string()).expect("another account's ledger");
	assert_eq!(upload(&app).await, StatusCode::INSUFFICIENT_STORAGE);
	assert_eq!(known_bytes(dir.path(), &alice()), 100);
}

#[tokio::test]
async fn without_a_quota_the_bucket_is_not_listed() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (backend, bucket) = mock().await;
	let state = state(dir.path(), Arc::new(backend), 0);
	let app = router(state.clone());

	assert_eq!(upload(&app).await, StatusCode::OK);
	let mut listed = HashMap::new();
	crate::api::upkeep_remote_blobs(&state, Duration::from_secs(60), &mut listed).await;

	assert_eq!(bucket.lock().unwrap().listings, 0);
	// `verify` lists the accounts that have a ledger.
	assert!(accounts_with_ledger(dir.path()).is_empty());

	// A ledger left from a limit that was lifted goes.
	record(dir.path(), &alice(), uuid::Uuid::now_v7(), 5).expect("record");
	crate::api::upkeep_remote_blobs(&state, Duration::from_secs(60), &mut listed).await;
	assert!(accounts_with_ledger(dir.path()).is_empty());
}

#[tokio::test]
async fn the_local_backend_keeps_no_ledger() {
	let dir = tempfile::tempdir().expect("tempdir");
	let backend = Arc::new(FsBackend::new(dir.path().to_path_buf()));
	let app = router(state(dir.path(), backend, QUOTA));

	assert_eq!(upload(&app).await, StatusCode::OK);
	assert_eq!(upload(&app).await, StatusCode::INSUFFICIENT_STORAGE);
	assert!(
		!dir.path()
			.join("blobs/accounts/alice/remote-usage.json")
			.exists()
	);
}

#[tokio::test]
async fn a_failed_first_listing_is_not_walked_again_by_the_next_upload() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, _backend, bucket) = server(dir.path()).await;
	bucket.lock().unwrap().fail_listing = true;

	assert_eq!(upload(&app).await, StatusCode::SERVICE_UNAVAILABLE);
	let walks = bucket.lock().unwrap().listings;
	assert_eq!(upload(&app).await, StatusCode::SERVICE_UNAVAILABLE);

	assert_eq!(bucket.lock().unwrap().listings, walks);
}

#[tokio::test]
async fn sidecars_left_without_their_payload_expire() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (backend, bucket) = mock().await;
	let state = state(dir.path(), Arc::new(backend), QUOTA);
	let key = format!("accounts/alice/{}.type", id("f1"));
	{
		let mut mock = bucket.lock().unwrap();
		mock.objects
			.insert(key.clone(), StoredObject { bytes: vec![0; 3] });
		mock.modified
			.insert(key.clone(), "2000-01-01T00:00:00.000Z".to_string());
	}

	let mut listed = HashMap::new();
	crate::api::upkeep_remote_blobs(&state, Duration::from_secs(60), &mut listed).await;

	assert!(!bucket.lock().unwrap().objects.contains_key(&key));
	assert_eq!(known_bytes(dir.path(), &alice()), 0);
}

/// The bytes of the objects of blobs in the bucket, and how many there are.
fn held(bucket: &Shared) -> (u64, usize) {
	let mock = bucket.lock().unwrap();
	let objects = mock
		.objects
		.iter()
		.filter(|(key, _)| !key.ends_with("/account.id"));
	(
		objects
			.clone()
			.map(|(_, object)| object.bytes.len() as u64)
			.sum(),
		objects.count(),
	)
}

#[tokio::test]
async fn a_write_that_fails_leaves_nothing_in_the_bucket_or_stays_counted() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, _backend, bucket) = server(dir.path()).await;
	bucket.lock().unwrap().fail_put = true;

	assert_eq!(upload(&app).await, StatusCode::INTERNAL_SERVER_ERROR);
	assert_eq!(held(&bucket), (0, 0), "what reached the bucket is removed");
	assert_eq!(known_bytes(dir.path(), &alice()), 0);

	bucket.lock().unwrap().fail_delete = true;
	assert_eq!(upload(&app).await, StatusCode::INTERNAL_SERVER_ERROR);
	assert!(known_bytes(dir.path(), &alice()) >= SIZE as u64);
}

/// Wait until `done` says so, for two seconds at most.
async fn until(done: impl Fn() -> bool) {
	for _ in 0..200 {
		if done() {
			return;
		}
		tokio::time::sleep(Duration::from_millis(10)).await;
	}
	panic!("it did not happen");
}

#[tokio::test]
async fn an_upload_the_client_leaves_is_stored_and_counted_whole() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, _backend, bucket) = server(dir.path()).await;
	let gate = Arc::new(tokio::sync::Semaphore::new(0));
	bucket.lock().unwrap().put_gate = Some(Arc::clone(&gate));

	let request = tokio::spawn(async move { upload(&app).await });
	until(|| bucket.lock().unwrap().puts_waiting > 0).await;
	request.abort();
	assert!(request.await.is_err(), "the request is dropped");
	gate.add_permits(16);

	until(|| held(&bucket).1 == 3 && known_bytes(dir.path(), &alice()) > 0).await;
	assert_eq!(known_bytes(dir.path(), &alice()), held(&bucket).0);
}

/// The ledger lock is busy when the upload settles: the blob is stored and its
/// intent keeps it counted against the quota until a listing counts it once.
#[tokio::test]
async fn a_settlement_the_ledger_cannot_record_keeps_the_blob_counted_once() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (app, backend, bucket) = server(dir.path()).await;
	let gate = Arc::new(tokio::sync::Semaphore::new(0));
	bucket.lock().unwrap().put_gate = Some(Arc::clone(&gate));
	let idle = Arc::strong_count(&backend);
	let lock_path = blob_path::account_dir(dir.path(), &alice())
		.expect("account dir")
		.join(".remote-usage.lock");

	let request = tokio::spawn({
		let app = app.clone();
		async move { upload(&app).await }
	});
	until(|| bucket.lock().unwrap().puts_waiting > 0).await;
	// The intent was recorded before the write, so the lock is free until now.
	let lock = FileLock::try_acquire(&lock_path)
		.expect("lock file")
		.expect("the lock is free");
	gate.add_permits(16);
	// The write task holds the backend until its settlement has failed.
	until(|| Arc::strong_count(&backend) == idle).await;

	assert_eq!(request.await.expect("request"), StatusCode::OK);
	// Payload and both sidecars: one blob, charged with the bytes it occupies.
	let (stored, objects) = held(&bucket);
	assert_eq!(objects, 3);
	assert_eq!(known_bytes(dir.path(), &alice()), stored);
	drop(lock);
	assert_eq!(upload(&app).await, StatusCode::INSUFFICIENT_STORAGE);

	correct(backend.as_ref(), dir.path(), &alice(), None)
		.await
		.expect("listing");
	assert_eq!(known_bytes(dir.path(), &alice()), stored);
	assert_eq!(held(&bucket), (stored, objects));
	assert_eq!(upload(&app).await, StatusCode::INSUFFICIENT_STORAGE);
}

/// Create one draft of alice's over JMAP, and give the answer of the call.
async fn create_draft(app: &Router) -> serde_json::Value {
	let body = serde_json::json!({
		"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
		"methodCalls": [["Email/set", {"accountId": "alice", "create": {"e": {
			"mailboxIds": {"INBOX": true},
			"from": [{"email": "alice@example.org"}],
			"subject": "s",
		}}}, "c"]],
	});
	let request = Request::builder()
		.method("POST")
		.uri("/jmap/api")
		.header(
			header::AUTHORIZATION,
			format!("Bearer {}", fixtures::api_token()),
		)
		.header(header::CONTENT_TYPE, "application/json")
		.body(Body::from(body.to_string()))
		.expect("request");
	let response = app.clone().oneshot(request).await.expect("response");
	let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
		.await
		.expect("body");
	let answer: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
	answer["methodResponses"][0][1].clone()
}

#[tokio::test]
async fn a_draft_is_refused_for_now_while_the_usage_is_not_known() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (backend, bucket) = mock().await;
	bucket.lock().unwrap().fail_listing = true;
	let app = router(state(dir.path(), Arc::new(backend), 100_000));

	let answer = create_draft(&app).await;

	assert_eq!(
		answer["notCreated"]["e"]["type"], "serverUnavailable",
		"{answer}"
	);
}

#[tokio::test]
async fn a_draft_waits_for_the_first_listing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (backend, _bucket) = mock().await;
	let app = router(state(dir.path(), Arc::new(backend), 100_000));

	let answer = create_draft(&app).await;

	assert!(answer["created"]["e"]["id"].is_string(), "{answer}");
}

/// A blob an older release wrote at the root of the bucket is in neither
/// listed prefix, so the ledger of its owner does not count it.
#[tokio::test]
async fn a_shared_blob_at_the_bucket_root_is_not_in_the_ledger_of_its_owner() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (backend, bucket) = mock().await;
	let shared = id("0020aabb").to_string();
	{
		let mut mock = bucket.lock().unwrap();
		mock.objects
			.insert(shared.clone(), StoredObject { bytes: vec![0; 40] });
		mock.objects.insert(
			format!("{shared}.owner"),
			StoredObject {
				bytes: b"alice".to_vec(),
			},
		);
	}

	correct(&backend, dir.path(), &alice(), None)
		.await
		.expect("listing");

	assert_eq!(known_bytes(dir.path(), &alice()), 0);
}
