//! S3 implementation of [`BlobBackend`]. Signs every request with
//! AWS Signature Version 4 (no SDK dependency — `aws-sdk-s3` is a tree of
//! modules for four verbs; SigV4 is small enough to own) and maps the four
//! HTTP verbs S3 exposes to the four [`BlobBackend`] methods:
//!
//! - `PutObject` → `put`
//! - `GetObject` → `get` (404 → `Ok(None)`, 401/403 → `BlobError::Auth`)
//! - `DeleteObject` → `delete` (404 → `Ok(())`)
//! - `ListObjectsV2` → `list` (the payload keys only; sidecars skipped)
//!
//! Object key layout mirrors the on-disk one: `<id>` for the payload,
//! `<id><suffix>` for sidecars (`""`, `".type"`, `".owner"`). The id is a
//! UUID, which is shell- and URL-safe as a key segment; no encoding needed.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use uuid::Uuid;

use super::BlobError;
use super::sigv4;
use super::{BlobAccount, BlobBackend, RemoteBlob, RetiredCheck};
use crate::directory_store::AccountId;
use limits::Limits;

mod fill;
mod inventory;
pub(crate) mod limits;
mod listing;
mod object;
mod purge;
mod wire;
use wire::{current_epoch, urlencode};

/// `Send + Sync` future alias specific to this module. Uses `'static` (with
/// the per-call state cloned into the `async move`) so the four verbs have
/// the same lifetime pattern, mirroring `OvhProvider::upsert`.
type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, BlobError>> + Send + 'a>>;

/// Internal state every async call needs. Cloneable so each trait method can
/// snapshot the configuration into its own future.
#[derive(Clone)]
struct Inner {
	client: reqwest::Client,
	limits: Limits,
	endpoint: String,
	bucket: String,
	region: String,
	access_key_id: String,
	secret_access_key: String,
}

/// An S3-backed blob store. Owners of `S3Backend` see only the public
/// constructor; the inner state is a single `Arc<Inner>` so cloning the
/// service for a task is a refcount bump.
pub struct S3Backend {
	inner: Arc<Inner>,
	/// Set once the server is stopping; the ownership pass looks at it.
	stop: AtomicBool,
	/// Set when the accounts could not be read whole: the ownership pass
	/// then replaces no marker.
	keep_markers: AtomicBool,
	/// Asked before the ownership pass replaces a marker.
	check: OnceLock<Arc<RetiredCheck>>,
}

impl S3Backend {
	/// Build the backend for one bucket. The endpoint is whatever URL the
	/// operator sets (`https://s3.us-east-1.amazonaws.com`, an S3-compatible
	/// service like MinIO at `http://minio.local:9000`, etc.); path-style
	/// addressing is used so the URL is deterministic regardless of the
	/// endpoint host style. S3 and every S3-compatible service accept
	/// path-style.
	pub fn new(
		endpoint: String,
		bucket: String,
		region: String,
		access_key_id: String,
		secret_access_key: String,
	) -> Self {
		Self::with_limits(
			endpoint,
			bucket,
			region,
			access_key_id,
			secret_access_key,
			Limits::DEFAULT,
		)
	}

	/// [`S3Backend::new`] with an explicit budget for what the endpoint may
	/// make this process spend.
	pub(crate) fn with_limits(
		endpoint: String,
		bucket: String,
		region: String,
		access_key_id: String,
		secret_access_key: String,
		limits: Limits,
	) -> Self {
		S3Backend {
			stop: AtomicBool::new(false),
			keep_markers: AtomicBool::new(false),
			check: OnceLock::new(),
			inner: Arc::new(Inner {
				client: limits.client(),
				limits,
				endpoint,
				bucket,
				region,
				access_key_id,
				secret_access_key,
			}),
		}
	}

	/// The object key for `(account, id, suffix)`: the account's partition,
	/// `accounts/<account>/<id><suffix>`. The account segment is
	/// percent-encoded down to the RFC 3986 unreserved set, so it is one
	/// path segment in the URL and already in the form SigV4 signs.
	/// `suffix` is `""` for the payload and `".type"` / `".owner"` for the
	/// sidecars, exactly what the on-disk layout uses.
	fn key(account: &BlobAccount, id: Uuid, suffix: &str) -> String {
		format!("accounts/{}/{id}{suffix}", urlencode(account.as_str()))
	}

	/// The key of the marker of a partition: the identifier of the account it
	/// belongs to, under the same prefix the blobs are.
	fn marker_key(account: &BlobAccount) -> String {
		format!(
			"accounts/{}/{}",
			urlencode(account.as_str()),
			crate::api::jmap::blob_path::PARTITION_ID
		)
	}

	/// The identifier the partition of `account` records, when it records
	/// one.
	///
	/// `Ok(None)`: the partition records none: the marker object is not
	/// there, so the partition belongs to whoever holds the name, as it did
	/// before the identifiers were recorded.
	///
	/// `Err`: the marker object is there but cannot be read, or it records no
	/// identifier: it is not UTF-8, it does not hold a valid identifier, or it
	/// is longer than [`super::MAX_MARKER`] bytes. A partition whose marker says
	/// nothing cannot be told apart from another account's, so it is neither
	/// read from nor written into: the failure is closed. The reading is the
	/// one the filesystem backend makes of its marker.
	async fn partition_id(
		inner: &Arc<Inner>,
		account: &BlobAccount,
	) -> Result<Option<AccountId>, BlobError> {
		let Some(bytes) = Self::get_or_legacy(Arc::clone(inner), Self::marker_key(account)).await?
		else {
			return Ok(None);
		};
		super::parse_marker(&bytes)
			.map(Some)
			.map_err(|reason| BlobError::Remote(reason.to_string()))
	}

	/// Whether the partition of `account` may be read and written by it: a
	/// partition that records another account's identifier is not this
	/// account's. Only the marker is read.
	async fn partition_is_ours(
		inner: &Arc<Inner>,
		account: &BlobAccount,
	) -> Result<bool, BlobError> {
		let recorded = Self::partition_id(inner, account).await?;
		Ok(Self::is_ours(account, recorded))
	}

	/// Whether the partition that records `recorded` belongs to `account`.
	fn is_ours(account: &BlobAccount, recorded: Option<AccountId>) -> bool {
		if account.id().is_none() && recorded.is_some() {
			account.log_refused_without_id();
		}
		recorded.is_none_or(|recorded| account.id() == Some(recorded))
	}

	/// The identifier the shared object stored as `blob`, the id with the
	/// prefix of its location, records in its `.owner-id` object, when it
	/// records one. A malformed object is an error.
	async fn shared_owner_id(
		inner: &Arc<Inner>,
		blob: &str,
	) -> Result<Option<AccountId>, BlobError> {
		let suffix = crate::api::jmap::blob_path::OWNER_ID_SUFFIX;
		let Some(bytes) = Self::get_key(Arc::clone(inner), format!("{blob}{suffix}")).await? else {
			return Ok(None);
		};
		super::parse_marker(&bytes)
			.map(Some)
			.map_err(|reason| BlobError::Remote(reason.to_string()))
	}

	/// Whether the shared object stored as `blob` may be read or removed by
	/// `account`, on the records of its own location. When the object records
	/// an identifier, that alone decides. Otherwise its
	/// `.owner` object has to name the account, so an object with no record
	/// that names it is nobody's who asks. The partition marker does not
	/// decide for the shared pool.
	async fn shared_is_ours(
		inner: &Arc<Inner>,
		blob: &str,
		account: &BlobAccount,
	) -> Result<bool, BlobError> {
		if let Some(recorded) = Self::shared_owner_id(inner, blob).await? {
			return Ok(crate::api::jmap::blob_path::holds_record(recorded, account));
		}
		let owner = Self::get_key(Arc::clone(inner), format!("{blob}.owner")).await?;
		Ok(owner.as_deref() == Some(account.as_str().as_bytes()))
	}

	/// Record the identifier of the account in its partition, and say whether
	/// the partition is then the account's. A marker is written only when
	/// there is none: one that records another identifier stays as it is, and
	/// only the ownership pass replaces it. An account without an identifier
	/// records none: a partition with no marker is then its own, and one that
	/// records an identifier is not.
	async fn claim_partition(inner: &Arc<Inner>, account: &BlobAccount) -> Result<bool, BlobError> {
		let standing = Self::partition_id(inner, account).await?;
		let Some(id) = account.id() else {
			return Ok(Self::is_ours(account, standing));
		};
		if let Some(standing) = standing {
			return Ok(standing == id);
		}
		Self::put_marker(inner, account, id).await?;
		Ok(true)
	}

	/// Whether the marker still records what [`Self::claim_partition`]
	/// accepted. A put asks this after its payload is written.
	async fn still_claimed(inner: &Arc<Inner>, account: &BlobAccount) -> Result<bool, BlobError> {
		let standing = Self::partition_id(inner, account).await?;
		Ok(match account.id() {
			Some(id) => standing == Some(id),
			None => Self::is_ours(account, standing),
		})
	}

	async fn put_marker(
		inner: &Arc<Inner>,
		account: &BlobAccount,
		id: AccountId,
	) -> Result<(), BlobError> {
		Self::put_key(
			Arc::clone(inner),
			Self::marker_key(account),
			format!("{id}\n").into_bytes(),
		)
		.await
	}

	/// The key older versions wrote, at the bucket root: `<id><suffix>`.
	/// Still read, and removed on delete, so blobs stored before the
	/// partitions keep being served to their recorded owner.
	fn shared_key(id: Uuid, suffix: &str) -> String {
		format!("{id}{suffix}")
	}

	/// The `Host:` header of every request: the authority of the endpoint.
	/// The bucket travels in the path only. A host that named the bucket
	/// would make S3 read the whole path as the key.
	fn host_header(inner: &Inner) -> String {
		let rest = inner
			.endpoint
			.trim_start_matches("https://")
			.trim_start_matches("http://");
		rest.split('/').next().unwrap_or_default().to_string()
	}

	/// Path-style URL for an object key.
	fn object_url(inner: &Inner, key: &str) -> String {
		let endpoint = inner.endpoint.trim_end_matches('/');
		format!("{endpoint}/{}/{}", inner.bucket, key)
	}

	/// The key an older release stored the object `key` under. That release
	/// named the bucket in the host as well as in the path, and S3 took the
	/// whole path as the key, so the bucket name leads it.
	fn legacy_key(inner: &Inner, key: &str) -> String {
		format!("{}/{key}", inner.bucket)
	}

	/// `GetObject` for `key`, and for the key an older release stored it
	/// under when `key` holds nothing.
	async fn get_or_legacy(inner: Arc<Inner>, key: String) -> Result<Option<Vec<u8>>, BlobError> {
		let legacy = Self::legacy_key(&inner, &key);
		match Self::get_key(Arc::clone(&inner), key).await? {
			Some(bytes) => Ok(Some(bytes)),
			None => Self::get_key(inner, legacy).await,
		}
	}

	/// Compute the four SigV4-signed values for an object-level verb whose
	/// canonical request has no query string.
	fn signed_object_headers(
		inner: &Inner,
		method: &str,
		key: &str,
		payload: &[u8],
	) -> SignedObjectHeaders {
		let host_header = Self::host_header(inner);
		let epoch = current_epoch();
		let (amz_date, date_stamp) = sigv4::timestamps(epoch);
		let payload_hash = sigv4::sha256_hex(payload);
		let canonical_uri = format!("/{}/{}", inner.bucket, key);
		let canonical_headers = format!(
			"host:{host_header}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
		);
		let signed = "host;x-amz-content-sha256;x-amz-date";
		let canonical_request =
			format!("{method}\n{canonical_uri}\n\n{canonical_headers}\n{signed}\n{payload_hash}");
		let scope = format!("{date_stamp}/{}/{}/aws4_request", inner.region, "s3");
		let string_to_sign = format!(
			"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
			sigv4::sha256_hex(canonical_request.as_bytes())
		);
		let key_material =
			sigv4::signing_key(&inner.secret_access_key, &date_stamp, &inner.region, "s3");
		let sig = sigv4::signature(&key_material, &string_to_sign);
		let authorization = format!(
			"AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={sig}",
			inner.access_key_id
		);
		SignedObjectHeaders {
			host: host_header,
			amz_date,
			payload_hash,
			authorization,
		}
	}

	/// Translate an HTTP response status to success / typed error. 401/403
	/// are the auth case; other non-2xx is generic.
	fn check(response: reqwest::Response) -> Result<(), BlobError> {
		let status = response.status();
		if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
			return Err(BlobError::Auth);
		}
		if !status.is_success() {
			return Err(BlobError::Remote(format!("HTTP {status}")));
		}
		Ok(())
	}
}

/// The four values an object-level request needs. Bundled together so the
/// four `BlobBackend` verbs all build it the same way.
struct SignedObjectHeaders {
	host: String,
	amz_date: String,
	payload_hash: String,
	authorization: String,
}

/// The error a write into a partition that belongs to another account gets.
fn foreign_partition() -> BlobError {
	BlobError::Io(std::io::Error::new(
		std::io::ErrorKind::PermissionDenied,
		"the blob partition belongs to another account",
	))
}

impl BlobBackend for S3Backend {
	fn get(
		&self,
		account: &BlobAccount,
		id: Uuid,
		suffix: &str,
	) -> BoxFuture<'static, Option<Vec<u8>>> {
		let inner = self.inner.clone();
		let partitioned = Self::key(account, id, suffix);
		let shared = Self::shared_key(id, suffix);
		let account = account.clone();
		let total = inner.limits.total;
		Box::pin(limits::within(total, async move {
			// The account's partition first, when it is the account's. A
			// partition that records another account's identifier holds blobs
			// that are not this account's: it is not asked for.
			if Self::partition_is_ours(&inner, &account).await?
				&& let Some(bytes) = Self::get_or_legacy(inner.clone(), partitioned).await?
			{
				return Ok(Some(bytes));
			}
			// Then the shared keys an older version wrote, at the root and under
			// the bucket name. Each one is checked on the records of its own
			// location: one they do not give to this account answers as absent.
			for prefix in [String::new(), Self::legacy_key(&inner, "")] {
				// Whose it is comes first, so that nothing of an object that
				// is not this account's is downloaded. A store that fails on
				// an owner record is an error, even where there is no object.
				if !Self::shared_is_ours(&inner, &format!("{prefix}{id}"), &account).await? {
					continue;
				}
				let key = format!("{prefix}{shared}");
				if let Some(bytes) = Self::get_key(inner.clone(), key).await? {
					return Ok(Some(bytes));
				}
			}
			Ok(None)
		}))
	}

	fn put(
		&self,
		account: &BlobAccount,
		id: Uuid,
		suffix: &str,
		bytes: &[u8],
	) -> BoxFuture<'static, ()> {
		let inner = self.inner.clone();
		let account = account.clone();
		let key = Self::key(&account, id, suffix);
		let payload = bytes.to_vec();
		let total = inner.limits.total;
		let payload_only = suffix.is_empty();
		Box::pin(limits::within(total, async move {
			// A partition that records another account is not written into.
			if !Self::claim_partition(&inner, &account).await? {
				return Err(foreign_partition());
			}
			if payload_only {
				crate::pause::at("blob_put_claimed", &inner.endpoint);
			}
			Self::put_key(Arc::clone(&inner), key.clone(), payload).await?;
			// The partition may have been handed to another account while the
			// payload was written: then the payload is taken back.
			if payload_only {
				crate::pause::at("blob_put_written", &inner.endpoint);
				// A look that fails takes the payload back too, before its
				// error is returned: the partition is not known to be ours.
				match Self::still_claimed(&inner, &account).await {
					Ok(true) => {}
					Ok(false) => {
						Self::delete_key(inner, key).await?;
						return Err(foreign_partition());
					}
					Err(error) => {
						Self::delete_key(inner, key).await?;
						return Err(error);
					}
				}
			}
			Ok(())
		}))
	}

	fn delete(&self, account: &BlobAccount, id: Uuid, suffix: &str) -> BoxFuture<'static, ()> {
		let inner = self.inner.clone();
		let partitioned = Self::key(account, id, suffix);
		let shared = Self::shared_key(id, suffix);
		let account = account.clone();
		let total = inner.limits.total;
		Box::pin(limits::within(total, async move {
			// A partition that records another account's identifier holds
			// blobs that are not this account's: they are not removed. A
			// shared key is removed only where the records of its location
			// give it to this account, the answer `get` gives for it. Both
			// names of each key go, so no copy an older release stored is read
			// back once the blob is deleted.
			if Self::partition_is_ours(&inner, &account).await? {
				Self::delete_key(inner.clone(), Self::legacy_key(&inner, &partitioned)).await?;
				Self::delete_key(inner.clone(), partitioned).await?;
			}
			for prefix in [Self::legacy_key(&inner, ""), String::new()] {
				if Self::shared_is_ours(&inner, &format!("{prefix}{id}"), &account).await? {
					Self::delete_key(inner.clone(), format!("{prefix}{shared}")).await?;
				}
			}
			Ok(())
		}))
	}

	fn list(&self) -> BoxFuture<'static, Vec<Uuid>> {
		let inner = self.inner.clone();
		Box::pin(async move {
			// Sidecars end in one of the suffixes of a blob; skip them so `list`
			// returns payload ids only. The check happens before the id is
			// read because the payload stem (a UUID) is also a valid UUID stem
			// for `<uuid>.type`, so a naive `split('.')` would land both on
			// the same id. Partitioned keys end in the id after the last `/`;
			// shared keys are the bare id.
			let payload_id = |key: &str| {
				let suffixes = &crate::api::jmap::blob_path::SUFFIXES[1..];
				if suffixes.iter().any(|suffix| key.ends_with(suffix)) {
					return None;
				}
				Uuid::parse_str(key.rsplit('/').next().unwrap_or_default()).ok()
			};
			let keys = Self::list_keys(&inner, |key| payload_id(key).is_some()).await?;
			Ok(keys.iter().filter_map(|key| payload_id(key)).collect())
		})
	}

	fn check_usable(&self) -> BoxFuture<'static, ()> {
		let inner = self.inner.clone();
		Box::pin(async move { Self::probe(&inner).await })
	}

	fn release_empty(&self, account: &BlobAccount) -> BoxFuture<'_, ()> {
		let inner = self.inner.clone();
		let account = account.clone();
		let total = inner.limits.total;
		Box::pin(limits::within(total, async move {
			// Every look that fails keeps the marker: only a marker that is
			// ours, with no payload under the partition, is removed.
			let Some(id) = account.id() else {
				return Ok(());
			};
			let Ok(Some(standing)) = Self::partition_id(&inner, &account).await else {
				return Ok(());
			};
			if standing != id {
				return Ok(());
			}
			if !matches!(Self::holds_payload(&inner, &account).await, Ok(false)) {
				return Ok(());
			}
			Self::delete_key(Arc::clone(&inner), Self::marker_key(&account)).await
		}))
	}

	fn purge_account(&self, account: &BlobAccount) -> BoxFuture<'static, u64> {
		let inner = self.inner.clone();
		let account = account.clone();
		Box::pin(async move {
			// The partition is cleared only when it belongs to the account: a
			// partition that records another identifier holds another
			// account's blobs, and a removal is not what gets rid of them.
			// The shared pool is not that partition's: the blobs there whose
			// `.owner` names this account are its own, and go whatever the
			// partition records.
			let ours = Self::partition_is_ours(&inner, &account).await?;
			let mut removed = 0u64;
			if ours {
				removed += Self::purge_partition(inner.clone(), account.clone()).await?;
			}
			removed += Self::purge_shared(inner, account).await?;
			Ok(removed)
		})
	}

	fn confirm_retired(&self, check: Arc<RetiredCheck>) {
		let _ = self.check.set(check);
	}

	fn keep_markers(&self) {
		self.keep_markers.store(true, Ordering::Relaxed);
	}

	fn stop_passes(&self) {
		self.stop.store(true, Ordering::Relaxed);
	}

	fn fill_account_ids<'a>(&'a self, accounts: &'a [(String, AccountId)]) -> BoxFuture<'a, u64> {
		Box::pin(async move { self.fill_account_ids(accounts).await })
	}

	fn keeps_remotely(&self) -> bool {
		true
	}

	fn account_blobs(&self, account: &BlobAccount) -> BoxFuture<'static, Vec<RemoteBlob>> {
		Box::pin(Self::inventory(self.inner.clone(), account.clone()))
	}
}
#[cfg(test)]
mod tests;
