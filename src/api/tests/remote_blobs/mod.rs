//! Uploads and listings against a blob store that keeps its objects remotely:
//! the usage of an account is then a ledger that a listing of the store sets.
//! The store is in memory, and the test decides when each listing and each
//! payload write may end, and which part of a write fails.

use std::collections::HashMap;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

use super::base::{TOKEN, test_state};
use crate::api::ApiState;
use crate::storage::{BlobAccount, BlobBackend, BlobError, RemoteBlob};

mod listings;
mod uploads;

/// The server default quota the tests that charge a store use.
pub(super) const QUOTA: u64 = 1_000_000;

/// Permits given to a gate that is open: more than any test takes.
const OPEN: usize = 1_000;

type Wait<'a, T> = Pin<Box<dyn Future<Output = Result<T, BlobError>> + Send + 'a>>;

/// The failures a test switches on.
#[derive(Default)]
struct Faults {
	/// A payload write stores half of its bytes and then fails.
	half_payload: AtomicBool,
	/// A `.type` write fails.
	type_fails: AtomicBool,
	/// Every delete fails.
	delete_fails: AtomicBool,
}

/// The remote store: its objects, the gates of its listings and of its payload
/// writes, and the faults.
pub(super) struct Remote {
	objects: Mutex<HashMap<(String, Uuid, String), Vec<u8>>>,
	/// Each listing takes one permit and ends when it has one.
	pub(super) listings: tokio::sync::Semaphore,
	/// Each payload write takes one permit and ends when it has one, after it
	/// counts itself in [`Remote::puts_waiting`].
	pub(super) puts: tokio::sync::Semaphore,
	pub(super) puts_waiting: AtomicUsize,
	faults: Faults,
}

/// A remote store whose listings and payload writes may end at once, or wait
/// for the test to give them permits.
pub(super) fn remote(listings_open: bool, puts_open: bool) -> Arc<Remote> {
	let permits = |open: bool| tokio::sync::Semaphore::new(if open { OPEN } else { 0 });
	Arc::new(Remote {
		objects: Mutex::default(),
		listings: permits(listings_open),
		puts: permits(puts_open),
		puts_waiting: AtomicUsize::new(0),
		faults: Faults::default(),
	})
}

impl Remote {
	/// Make the next `count` listings and payload writes that wait for a permit
	/// go on.
	pub(super) fn let_listings_end(&self, count: usize) {
		self.listings.add_permits(count);
	}

	/// The payload writes that landed, and the objects of every kind.
	pub(super) fn stored(&self) -> usize {
		self.objects.lock().expect("objects").len()
	}

	/// Fail the `.type` write of every upload from now on.
	pub(super) fn fail_type_writes(&self) {
		self.faults.type_fails.store(true, SeqCst);
	}

	/// Fail every delete from now on.
	pub(super) fn fail_deletes(&self) {
		self.faults.delete_fails.store(true, SeqCst);
	}

	/// Store half of the next payload and fail it.
	pub(super) fn fail_payload_halfway(&self) {
		self.faults.half_payload.store(true, SeqCst);
	}
}

fn key(account: &BlobAccount, id: Uuid, suffix: &str) -> (String, Uuid, String) {
	(account.as_str().to_string(), id, suffix.to_string())
}

impl BlobBackend for Remote {
	fn get(&self, account: &BlobAccount, id: Uuid, suffix: &str) -> Wait<'_, Option<Vec<u8>>> {
		let found = self
			.objects
			.lock()
			.expect("objects")
			.get(&key(account, id, suffix))
			.cloned();
		Box::pin(async move { Ok(found) })
	}

	fn put(&self, account: &BlobAccount, id: Uuid, suffix: &str, bytes: &[u8]) -> Wait<'_, ()> {
		let stored = key(account, id, suffix);
		let bytes = bytes.to_vec();
		let payload = suffix.is_empty();
		let type_fails = suffix == ".type" && self.faults.type_fails.load(SeqCst);
		Box::pin(async move {
			if payload {
				self.puts_waiting.fetch_add(1, SeqCst);
				let permit = self.puts.acquire().await;
				self.puts_waiting.fetch_sub(1, SeqCst);
				let _permit =
					permit.map_err(|_| BlobError::Remote("the store is closed".to_string()))?;
			}
			if type_fails {
				return Err(BlobError::Io(std::io::Error::other(
					"the connection dropped",
				)));
			}
			if payload && self.faults.half_payload.load(SeqCst) {
				let half = bytes[..bytes.len() / 2].to_vec();
				self.objects.lock().expect("objects").insert(stored, half);
				return Err(BlobError::Io(std::io::Error::other(
					"the connection dropped",
				)));
			}
			self.objects.lock().expect("objects").insert(stored, bytes);
			Ok(())
		})
	}

	fn delete(&self, account: &BlobAccount, id: Uuid, suffix: &str) -> Wait<'_, ()> {
		let gone = key(account, id, suffix);
		Box::pin(async move {
			if self.faults.delete_fails.load(SeqCst) {
				return Err(BlobError::Remote("the store does not answer".to_string()));
			}
			self.objects.lock().expect("objects").remove(&gone);
			Ok(())
		})
	}

	fn list(&self) -> Wait<'_, Vec<Uuid>> {
		let ids: Vec<Uuid> = self
			.objects
			.lock()
			.expect("objects")
			.keys()
			.map(|(_, id, _)| *id)
			.collect();
		Box::pin(async move { Ok(ids) })
	}

	fn keeps_remotely(&self) -> bool {
		true
	}

	fn account_blobs(&self, _account: &BlobAccount) -> Wait<'_, Vec<RemoteBlob>> {
		Box::pin(async move {
			let permit = self.listings.acquire().await;
			let _permit =
				permit.map_err(|_| BlobError::Remote("the store is closed".to_string()))?;
			Ok(Vec::new())
		})
	}
}

/// The API over `store`, with the server default quota `quota` (0 is none).
pub(super) fn state(dir: &Path, store: Arc<Remote>, quota: u64) -> ApiState {
	let backend: Arc<dyn BlobBackend> = store;
	test_state(dir, 0)
		.with_blob_backend(backend)
		.with_quota(quota)
}

/// The partition of alice, the account the upload routes name.
pub(super) fn alice() -> BlobAccount {
	BlobAccount::new("alice").expect("alice")
}

/// `POST /jmap/upload/alice` of `size` bytes: the status and the answer.
pub(super) async fn upload(app: &Router, size: usize) -> (StatusCode, Value) {
	let request = Request::builder()
		.method("POST")
		.uri("/jmap/upload/alice")
		.header(header::AUTHORIZATION, format!("Bearer {}", TOKEN.as_str()))
		.header(header::CONTENT_TYPE, "application/octet-stream")
		.body(Body::from(vec![1u8; size]))
		.expect("request");
	let response = app.clone().oneshot(request).await.expect("response");
	let status = response.status();
	let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
		.await
		.expect("body");
	(
		status,
		serde_json::from_slice(&bytes).unwrap_or(Value::Null),
	)
}

/// One JMAP call as the configured token: its response, `[name, arguments,
/// callId]`, of each call in `calls`, in order.
pub(super) async fn call(app: &Router, calls: Vec<Value>) -> (StatusCode, Value) {
	let request = Request::builder()
		.method("POST")
		.uri("/jmap/api")
		.header(header::AUTHORIZATION, format!("Bearer {}", TOKEN.as_str()))
		.header(header::CONTENT_TYPE, "application/json")
		.body(Body::from(json!({ "methodCalls": calls }).to_string()))
		.expect("request");
	let response = app.clone().oneshot(request).await.expect("response");
	let status = response.status();
	let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
		.await
		.expect("body");
	(
		status,
		serde_json::from_slice(&bytes).unwrap_or(Value::Null),
	)
}

/// The `Email/set` call that creates one message in `account`.
pub(super) fn create_in(account: &str) -> Value {
	json!(["Email/set", {"accountId": account, "create": {"e": {
		"mailboxIds": {"INBOX": true},
		"from": [{"email": format!("{account}@example.org")}],
		"subject": "s",
	}}}, "c"])
}

/// Poll `done` until it holds, for ten seconds at most.
pub(super) async fn until(done: impl Fn() -> bool) {
	for _ in 0..10_000 {
		if done() {
			return;
		}
		tokio::time::sleep(Duration::from_millis(1)).await;
	}
	panic!("it did not happen");
}
