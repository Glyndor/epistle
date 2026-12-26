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
use std::sync::Arc;

use uuid::Uuid;

use super::BlobError;
use super::MAX_MARKER;
use super::sigv4;
use super::{BlobAccount, BlobBackend, RemoteBlob};
use crate::directory_store::AccountId;
use limits::Limits;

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
	/// `Ok(None)`: the partition records none — the marker object is not
	/// there, so the partition belongs to whoever holds the name, as it did
	/// before the identifiers were recorded.
	///
	/// `Err`: the marker object is there but cannot be read, or it records no
	/// identifier: it is not UTF-8, it does not hold a valid identifier, or it
	/// is longer than [`MAX_MARKER`] bytes. A partition whose marker says
	/// nothing cannot be told apart from another account's, so it is neither
	/// read from nor written into: the failure is closed.
	///
	/// The marker is not asked for when the account holds no identifier: a
	/// partition can only belong to another account when the account holds
	/// one to tell it apart with.
	async fn partition_id(
		inner: &Arc<Inner>,
		account: &BlobAccount,
	) -> Result<Option<AccountId>, BlobError> {
		if account.id().is_none() {
			return Ok(None);
		}
		let Some(bytes) = Self::get_or_legacy(Arc::clone(inner), Self::marker_key(account)).await?
		else {
			return Ok(None);
		};
		// A marker is an identifier and a newline: an object longer than
		// that is not one.
		if bytes.len() as u64 > MAX_MARKER {
			return Err(BlobError::Remote(
				"the partition marker is longer than a marker".to_string(),
			));
		}
		let Ok(text) = std::str::from_utf8(&bytes) else {
			return Err(BlobError::Remote(
				"the partition marker is not text".to_string(),
			));
		};
		match text.trim().parse::<AccountId>() {
			Ok(id) => Ok(Some(id)),
			Err(_) => Err(BlobError::Remote(
				"the partition marker records no account identifier".to_string(),
			)),
		}
	}

	/// Whether the partition of `account` may be read and written by it: a
	/// partition that records another account's identifier holds blobs that
	/// are not this account's.
	async fn partition_is_ours(
		inner: &Arc<Inner>,
		account: &BlobAccount,
	) -> Result<bool, BlobError> {
		let recorded = Self::partition_id(inner, account).await?;
		Ok(Self::is_ours(account, recorded))
	}

	/// Whether the partition that records `recorded` belongs to `account`.
	fn is_ours(account: &BlobAccount, recorded: Option<AccountId>) -> bool {
		match (account.id(), recorded) {
			(Some(current), Some(recorded)) => current == recorded,
			_ => true,
		}
	}

	/// Record the identifier of the account in its partition, when the
	/// partition records none yet. An account without an identifier records
	/// none: the partition then belongs to whoever holds the name.
	async fn claim_partition(
		inner: &Arc<Inner>,
		account: &BlobAccount,
		recorded: Option<AccountId>,
	) -> Result<(), BlobError> {
		let Some(id) = account.id() else {
			return Ok(());
		};
		if recorded.is_some() {
			return Ok(());
		}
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
		Box::pin(async move {
			// A partition that records another account's identifier holds
			// blobs that are not this account's: they are not read.
			if !Self::partition_is_ours(&inner, &account).await? {
				return Ok(None);
			}
			// The account's partition first, then the shared keys an older
			// version wrote. Another account's partition is never asked for.
			match Self::get_or_legacy(inner.clone(), partitioned).await? {
				Some(bytes) => Ok(Some(bytes)),
				None => Self::get_or_legacy(inner, shared).await,
			}
		})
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
		Box::pin(async move {
			// A partition that records another account's identifier belongs
			// to another account: nothing is written into it.
			let recorded = Self::partition_id(&inner, &account).await?;
			if !Self::is_ours(&account, recorded) {
				return Err(BlobError::Io(std::io::Error::new(
					std::io::ErrorKind::PermissionDenied,
					"the blob partition belongs to another account",
				)));
			}
			// The partition records the account it belongs to, so that the
			// account that takes the name later does not read what this one
			// wrote.
			Self::claim_partition(&inner, &account, recorded).await?;
			Self::put_key(inner, key, payload).await
		})
	}

	fn delete(&self, account: &BlobAccount, id: Uuid, suffix: &str) -> BoxFuture<'static, ()> {
		let inner = self.inner.clone();
		let partitioned = Self::key(account, id, suffix);
		let shared = Self::shared_key(id, suffix);
		let account = account.clone();
		Box::pin(async move {
			// A partition that records another account's identifier holds
			// blobs that are not this account's: they are not removed. The
			// answer is the one `get` gives for it — the blob is not there
			// for this account — so nothing is deleted.
			if !Self::partition_is_ours(&inner, &account).await? {
				return Ok(());
			}
			// Both names are removed, so no copy an older release stored is
			// read back once the blob is deleted.
			for key in [partitioned, shared] {
				Self::delete_key(inner.clone(), Self::legacy_key(&inner, &key)).await?;
				Self::delete_key(inner.clone(), key).await?;
			}
			Ok(())
		})
	}

	fn list(&self) -> BoxFuture<'static, Vec<Uuid>> {
		let inner = self.inner.clone();
		Box::pin(async move {
			// Sidecars end with `.type` or `.owner`; skip them so `list`
			// returns payload ids only. The check happens before the id is
			// read because the payload stem (a UUID) is also a valid UUID stem
			// for `<uuid>.type`, so a naive `split('.')` would land both on
			// the same id. Partitioned keys end in the id after the last `/`;
			// shared keys are the bare id.
			let payload_id = |key: &str| {
				if key.ends_with(".type") || key.ends_with(".owner") {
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

	fn keeps_remotely(&self) -> bool {
		true
	}

	fn account_blobs(&self, account: &BlobAccount) -> BoxFuture<'static, Vec<RemoteBlob>> {
		Box::pin(Self::inventory(self.inner.clone(), account.clone()))
	}
}
#[cfg(test)]
mod tests;
