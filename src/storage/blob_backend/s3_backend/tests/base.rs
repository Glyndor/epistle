//! Tests for the S3 backend. The suite stands up an axum process that mimics
//! enough of S3 to exercise every verb (PUT, GET, DELETE, LIST) and to
//! distinguish 200/204/404/401/403 the way S3 does. There is no real S3
//! here: every assertion observes the mock state, the bytes it received, and
//! the SigV4 headers attached to those bytes.
//!
//! The "control" tests guard the obvious regressions:
//! - `fs default does no network` (a config without `[storage.blobs]` keeps
//!   blobs on disk and never opens a socket); this lives in
//!   `lib.rs::tests` because the assertion is about wiring, not about S3
//!   internals.
//! - `signature_matches_aws_published_vector` (SigV4 against AWS's own
//!   `Task 3` reference vector, the same one [`crate::dns::providers::route53::tests`]
//!   uses); lives in `sigv4_tests.rs` so the SigV4 surface is testable in
//!   isolation from HTTP.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use super::listing::list_objects;
use super::upload_faults::put_object;
use super::*;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, put};

/// What the mock keeps in memory for one object.
#[derive(Clone)]
pub(super) struct StoredObject {
	pub(super) bytes: Vec<u8>,
}

#[derive(Default)]
pub(super) struct MockState {
	pub(super) objects: HashMap<String, StoredObject>,
	/// Captured headers from the most recent request: keys are lower-cased.
	pub(super) last_headers: HeaderMap,
	/// Captured method from the most recent request, useful for tests that
	/// want to confirm the request verb.
	pub(super) last_method: String,
	/// Captured query string (`?` excluded) from the most recent request.
	/// SigV4 signs the canonical query, so the test against the AWS vector
	/// reads from this rather than from the in-memory state.
	pub(super) last_query: String,
	/// The `LastModified` a listing answers for a key; none for the others.
	pub(super) modified: HashMap<String, String>,
	/// Most keys in one page of a listing; `0` puts them all in one.
	pub(super) page_size: usize,
	/// Listings answered so far, or asked for and not answered.
	pub(super) listings: usize,
	/// Every listing answers 500.
	pub(super) fail_listing: bool,
	/// Every listing after the next one that is answered answers 500.
	pub(super) fail_after_listing: bool,
	/// No listing is ever answered.
	pub(super) hang_listing: bool,
	/// When `true`, `GET /<bucket>/<key>` returns 403 Forbidden rather than
	/// the usual 404/200 path. Used to assert that an `Auth` error is
	/// distinguished from "absent".
	pub(super) forbid_bucket: bool,
	/// The `PUT` of an object of a blob keeps it and answers 500.
	pub(super) fail_put: bool,
	/// Every `DELETE` answers 500 and removes nothing.
	pub(super) fail_delete: bool,
	/// The `DELETE` of this key answers 500 and removes nothing.
	pub(super) fail_delete_of: Option<String>,
	/// When set, the `PUT` of an object of a blob waits for a permit.
	pub(super) put_gate: Option<Arc<tokio::sync::Semaphore>>,
	/// The `PUT`s that have come to the gate.
	pub(super) puts_waiting: usize,
	/// Keys that go when the `PUT` of an `.owner-id` lands, as under a purge
	/// that runs beside it.
	pub(super) gone_with_owner_id: Vec<String>,
	/// Keys that go once a listing that shows them is answered.
	pub(super) gone_after_listing: Vec<String>,
	/// Keys that go when the `PUT` of a partition marker lands.
	pub(super) gone_with_marker: Vec<String>,
	/// The object requests answered so far, in order: method and stored key.
	pub(super) calls: Vec<(String, String)>,
}

pub(super) type Shared = Arc<Mutex<MockState>>;

async fn get_object(
	State(state): State<Shared>,
	Path((bucket, key)): Path<(String, String)>,
	headers: HeaderMap,
) -> (StatusCode, axum::body::Bytes) {
	let mut s = state.lock().unwrap();
	let stored = stored_key(&headers, &bucket, &key);
	s.last_headers = headers;
	s.last_method = "GET".to_string();
	s.calls.push(("GET".to_string(), stored.clone()));
	if s.forbid_bucket {
		return (StatusCode::FORBIDDEN, axum::body::Bytes::new());
	}
	match s.objects.get(&stored) {
		Some(obj) => (StatusCode::OK, axum::body::Bytes::from(obj.bytes.clone())),
		None => (StatusCode::NOT_FOUND, axum::body::Bytes::new()),
	}
}

async fn delete_object(
	State(state): State<Shared>,
	Path((bucket, key)): Path<(String, String)>,
	headers: HeaderMap,
) -> StatusCode {
	let mut s = state.lock().unwrap();
	let stored = stored_key(&headers, &bucket, &key);
	s.last_headers = headers;
	s.last_method = "DELETE".to_string();
	s.calls.push(("DELETE".to_string(), stored.clone()));
	if s.fail_delete || s.fail_delete_of.as_ref() == Some(&stored) {
		return StatusCode::INTERNAL_SERVER_ERROR;
	}
	match s.objects.remove(&stored) {
		Some(_) => StatusCode::NO_CONTENT,
		None => StatusCode::NOT_FOUND,
	}
}

pub(super) async fn mock() -> (S3Backend, Shared) {
	mock_with(|_| {}).await
}

/// Build the mock and the backend; the closure may pre-populate the mock's
/// object store so the suite can assert on a non-empty list.
pub(super) async fn mock_with(setup: impl FnOnce(&mut MockState)) -> (S3Backend, Shared) {
	let state: Shared = Arc::new(Mutex::new(MockState::default()));
	setup(&mut state.lock().unwrap());
	let app = Router::new()
		.route("/{bucket}/{*key}", put(put_object).delete(delete_object))
		.route("/{bucket}/{*key}", get(get_object))
		.route("/{bucket}/", get(list_objects).put(list_objects))
		.with_state(state.clone());
	let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
	let addr = listener.local_addr().unwrap();
	tokio::spawn(async move {
		let _ = axum::serve(listener, app).await;
	});
	let backend = S3Backend::new(
		format!("http://{addr}"),
		"mail".into(),
		"us-east-1".into(),
		"AKID".into(),
		// Generated at runtime: never put a real or example-publisher
		// AWS secret here, even in test code. The mock does not check
		// credentials, so any opaque string works.
		Uuid::now_v7().to_string(),
	);
	(backend, state)
}

pub(super) fn id(tail: &str) -> Uuid {
	// v7-shaped id: timestamp-led, random tail. The host only sees the
	// `id` and `suffix` from the trait; this fixture pins a UUID that
	// survives the literal-vs-parsed round-trip. `tail` lands in the last
	// group (12 hex chars max) so callers stay within UUID format rules.
	let padded = format!("{tail:0>12}");
	let hex = padded[..12].to_string();
	let uuid = format!("0198f2c1-9a4b-7000-8000-{hex}");
	Uuid::parse_str(&uuid).expect("fixture")
}

/// The account partition most tests write into.
fn alice() -> crate::storage::BlobAccount {
	crate::storage::BlobAccount::new("alice").expect("alice")
}

#[tokio::test]
async fn put_then_get_round_trips_bytes() {
	let (backend, _state) = mock().await;
	let blob_id = id("0001aabb");
	backend
		.put(&alice(), blob_id, "", b"hello-blob")
		.await
		.expect("put");
	let read = backend.get(&alice(), blob_id, "").await.expect("get");
	assert_eq!(read, Some(b"hello-blob".to_vec()));
}

#[tokio::test]
async fn sidecar_put_lands_under_its_own_suffix() {
	// The upload handler writes `.type` and `.owner` sidecars with their
	// own suffixes; the mock's object-store keys are exactly those
	// suffixes, so the backend must keep them addressable independently.
	let (backend, state) = mock().await;
	let blob_id = id("0002ccdd");
	backend
		.put(&alice(), blob_id, "", b"payload")
		.await
		.expect("payload put");
	backend
		.put(&alice(), blob_id, ".type", b"text/plain")
		.await
		.expect("type put");
	backend
		.put(&alice(), blob_id, ".owner", b"alice")
		.await
		.expect("owner put");
	let s = state.lock().unwrap();
	assert!(s.objects.contains_key(&format!("accounts/alice/{blob_id}")));
	assert!(
		s.objects
			.contains_key(&format!("accounts/alice/{blob_id}.type"))
	);
	assert!(
		s.objects
			.contains_key(&format!("accounts/alice/{blob_id}.owner"))
	);
	assert_eq!(
		s.objects
			.get(&format!("accounts/alice/{blob_id}.type"))
			.unwrap()
			.bytes,
		b"text/plain".to_vec()
	);
	assert_eq!(
		s.objects
			.get(&format!("accounts/alice/{blob_id}.owner"))
			.unwrap()
			.bytes,
		b"alice".to_vec()
	);
}

#[tokio::test]
async fn get_of_an_absent_key_returns_none() {
	let (backend, _state) = mock().await;
	let blob_id = id("0003eeff");
	let read = backend.get(&alice(), blob_id, "").await.expect("get");
	assert_eq!(read, None, "absent object must be a clean `None`");
}

#[tokio::test]
async fn delete_absent_key_is_ok_so_caller_does_not_branch() {
	let (backend, _state) = mock().await;
	let blob_id = id("0004aabb");
	// Deleting something that was never written is a no-op (S3 returns 404
	// for `NoSuchKey`, which we map to `Ok(())`).
	let outcome = backend.delete(&alice(), blob_id, "").await;
	assert!(
		outcome.is_ok(),
		"delete of an absent key must be Ok: {outcome:?}"
	);
}

#[tokio::test]
async fn delete_present_key_actually_removes_it() {
	let (backend, state) = mock().await;
	let blob_id = id("0005ccdd");
	backend.put(&alice(), blob_id, "", b"x").await.expect("put");
	backend.delete(&alice(), blob_id, "").await.expect("delete");
	let s = state.lock().unwrap();
	assert!(!s.objects.contains_key(&format!("accounts/alice/{blob_id}")));
}

#[tokio::test]
async fn list_returns_every_payload_and_skips_sidecars() {
	let (backend, state) = mock_with(|s| {
		s.objects.insert(
			id("00060001").to_string(),
			StoredObject {
				bytes: b"a".to_vec(),
			},
		);
		s.objects.insert(
			format!("{}.type", id("00060001")),
			StoredObject {
				bytes: b"text/plain".to_vec(),
			},
		);
		s.objects.insert(
			format!("{}.owner", id("00060001")),
			StoredObject {
				bytes: b"alice".to_vec(),
			},
		);
		s.objects.insert(
			id("00060002").to_string(),
			StoredObject {
				bytes: b"b".to_vec(),
			},
		);
	})
	.await;
	let mut ids = backend.list().await.expect("list");
	ids.sort();
	let mut want = vec![id("00060001"), id("00060002")];
	want.sort();
	assert_eq!(ids, want, "sidecars must be skipped");
	// Sanity: nothing else landed in the mock besides the four we put.
	let s = state.lock().unwrap();
	assert_eq!(s.objects.len(), 4);
}

#[tokio::test]
async fn forbid_bucket_returns_blob_error_auth_not_none() {
	// A 403 from the bucket must be reported as `Auth`, never as "object
	// not found". Otherwise a server chasing a wrong bucket policy would
	// mistake a permissions mismatch for a clean download.
	let (backend, state) = mock_with(|s| {
		s.forbid_bucket = true;
		s.objects.insert(
			id("0007aabb").to_string(),
			StoredObject {
				bytes: b"x".to_vec(),
			},
		);
	})
	.await;
	let outcome = backend.get(&alice(), id("0007aabb"), "").await;
	assert!(
		matches!(outcome, Err(BlobError::Auth)),
		"403 must be Auth, got {outcome:?}"
	);
	let _ = state; // suppress unused
}

#[tokio::test]
async fn requests_carry_a_signed_authorization_header() {
	// Even without checking the exact signature bytes (the
	// `signature_matches_aws_published_vector` test in `sigv4_tests.rs` is
	// the load-bearing one), every request must carry an
	// `Authorization: AWS4-HMAC-SHA256 ...` header with the expected
	// credential scope and signed-headers list. This is the end-to-end
	// guard against a silent refactor that stops attaching the header at
	// all.
	let (backend, state) = mock().await;
	let blob_id = id("0008bbcc");
	backend.put(&alice(), blob_id, "", b"x").await.expect("put");
	let captured = {
		let s = state.lock().unwrap();
		(
			s.last_headers
				.get("authorization")
				.and_then(|v| v.to_str().ok())
				.map(str::to_string)
				.expect("an Authorization header is attached to every request"),
			s.last_headers
				.get("x-amz-content-sha256")
				.and_then(|v| v.to_str().ok())
				.map(str::to_string)
				.expect("x-amz-content-sha256"),
		)
	};
	let (auth, sha) = captured;
	assert!(
		auth.starts_with("AWS4-HMAC-SHA256 Credential=AKID/"),
		"{auth}"
	);
	assert!(
		auth.contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date"),
		"{auth}"
	);
	// x-amz-content-sha256 of `b"x"` matches the documented SHA-256.
	assert_eq!(
		sha,
		"2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881",
	);
}

#[tokio::test]
async fn unit_urlencode_round_trips_unreserved_characters() {
	for byte in b'A'..=b'Z' {
		assert_eq!(
			urlencode(&(byte as char).to_string()),
			(byte as char).to_string()
		);
	}
	assert_eq!(urlencode("hello-world"), "hello-world");
	assert_eq!(urlencode("a.b_c-d~e"), "a.b_c-d~e");
	// Reserved characters get percent-encoded.
	assert_eq!(urlencode("a/b"), "a%2Fb");
	assert_eq!(urlencode("a b"), "a%20b");
}

#[tokio::test]
async fn a_blob_is_found_only_in_its_own_partition() {
	let (backend, _state) = mock().await;
	let blob_id = id("0009aabb");
	backend
		.put(&alice(), blob_id, "", b"mine")
		.await
		.expect("put");
	let bob = crate::storage::BlobAccount::new("bob").expect("bob");
	let read = backend.get(&bob, blob_id, "").await.expect("get");
	assert_eq!(read, None, "alice's object must not be found as bob");
}

#[tokio::test]
async fn shared_keys_from_before_the_partitions_are_still_read_and_deleted() {
	let blob_id = id("000acafe");
	let (backend, state) = mock_with(|s| {
		s.objects.insert(
			blob_id.to_string(),
			StoredObject {
				bytes: b"older".to_vec(),
			},
		);
		s.objects.insert(
			format!("{blob_id}.owner"),
			StoredObject {
				bytes: b"alice".to_vec(),
			},
		);
	})
	.await;
	let read = backend.get(&alice(), blob_id, "").await.expect("get");
	assert_eq!(read, Some(b"older".to_vec()));
	backend.delete(&alice(), blob_id, "").await.expect("delete");
	assert!(
		!state
			.lock()
			.unwrap()
			.objects
			.contains_key(&blob_id.to_string()),
		"shared key removed"
	);
}

#[tokio::test]
async fn an_account_name_stays_one_key_segment_and_lists_back() {
	let (backend, state) = mock().await;
	let blob_id = id("000b0b0b");
	let spaced = crate::storage::BlobAccount::new("ann b?#").expect("plain component");
	backend.put(&spaced, blob_id, "", b"x").await.expect("put");
	let read = backend.get(&spaced, blob_id, "").await.expect("get");
	assert_eq!(read, Some(b"x".to_vec()));
	assert!(
		state
			.lock()
			.unwrap()
			.objects
			.contains_key(&format!("accounts/ann b?#/{blob_id}")),
		"the decoded key keeps the account as one segment"
	);
	assert_eq!(backend.list().await.expect("list"), vec![blob_id]);
}

fn object(bytes: &[u8]) -> StoredObject {
	StoredObject {
		bytes: bytes.to_vec(),
	}
}

#[tokio::test]
async fn purging_an_account_deletes_its_partition_and_the_shared_keys_it_owns() {
	let own = id("0010aaaa");
	let older = id("0011bbbb");
	let bobs = id("0012cccc");
	let older_bobs = id("0013dddd");
	let unowned = id("0014eeee");
	let (backend, state) = mock_with(|s| {
		for (key, bytes) in [
			(format!("accounts/alice/{own}"), &b"payload"[..]),
			(format!("accounts/alice/{own}.type"), b"text/plain"),
			(format!("accounts/alice/{own}.owner"), b"alice"),
			(format!("accounts/bob/{bobs}"), b"payload"),
			(older.to_string(), b"payload"),
			(format!("{older}.type"), b"text/plain"),
			(format!("{older}.owner"), b"alice"),
			(older_bobs.to_string(), b"payload"),
			(format!("{older_bobs}.owner"), b"bob"),
			(unowned.to_string(), b"payload"),
		] {
			s.objects.insert(key, object(bytes));
		}
	})
	.await;

	let removed = backend.purge_account(&alice()).await.expect("purge");

	assert_eq!(removed, 2, "the payload of the partition and the older one");
	let mut left: Vec<String> = state.lock().unwrap().objects.keys().cloned().collect();
	left.sort();
	let mut expected = vec![
		format!("accounts/bob/{bobs}"),
		older_bobs.to_string(),
		format!("{older_bobs}.owner"),
		unowned.to_string(),
	];
	expected.sort();
	assert_eq!(left, expected);
}

#[tokio::test]
async fn purging_an_account_whose_name_needs_encoding_deletes_its_objects() {
	let blob_id = id("0015ffff");
	let spaced = crate::storage::BlobAccount::new("ann b?#").expect("plain component");
	let (backend, state) = mock().await;
	backend.put(&spaced, blob_id, "", b"x").await.expect("put");
	backend
		.put(&spaced, blob_id, ".owner", b"ann b?#")
		.await
		.expect("put owner");

	assert_eq!(backend.purge_account(&spaced).await.expect("purge"), 1);
	assert!(state.lock().unwrap().objects.is_empty());
}

#[tokio::test]
async fn a_purge_that_cannot_read_an_owner_is_an_error_not_a_smaller_purge() {
	let older = id("0016abab");
	let (backend, state) = mock_with(|s| {
		s.objects.insert(format!("{older}.owner"), object(b"alice"));
		s.objects.insert(older.to_string(), object(b"payload"));
		s.forbid_bucket = true;
	})
	.await;

	let result = backend.purge_account(&alice()).await;

	assert!(matches!(result, Err(BlobError::Auth)), "{result:?}");
	assert_eq!(
		state.lock().unwrap().objects.len(),
		2,
		"nothing was deleted"
	);
}

#[tokio::test]
async fn check_usable_asks_the_bucket_for_a_page_of_one_key() {
	let (backend, state) = mock().await;
	backend.check_usable().await.expect("usable");
	let s = state.lock().unwrap();
	assert_eq!(s.last_query, "list-type=2&max-keys=1");
}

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
