//! Deleting what an account owns from the bucket: the objects of its
//! partition, and the shared keys older versions wrote whose `.owner` sidecar
//! names it. A listing that fails, or one past the limits of the backend, is
//! an error and stops the deletion: a bucket that could not be walked is not
//! an empty one.
//!
//! The two passes are separate on purpose: a partition that records another
//! account's identifier is not this account's to clear, while the shared pool
//! is keyed by the name of the account and is.

use std::sync::Arc;

use uuid::Uuid;

use super::wire::urlencode;
use super::{BlobAccount, BoxFuture, Inner, S3Backend};

/// The sidecar suffixes of a shared blob, the payload having none.
const SUFFIXES: [&str; 3] = [".type", "", ".owner"];

impl S3Backend {
	/// Delete the objects of the partition of `account`: its payloads, their
	/// sidecars and the marker of the partition. Say how many payloads went.
	pub(super) fn purge_partition(
		inner: Arc<Inner>,
		account: BlobAccount,
	) -> BoxFuture<'static, u64> {
		Box::pin(async move {
			// Keys come back from the listing as the store holds them, decoded;
			// a key sent in a request is the encoded form, as `key` builds it.
			let prefix = format!("accounts/{}/", account.as_str());
			let mut removed = 0u64;
			let partition = Self::list_keys(&inner, |key| key.starts_with(&prefix)).await?;
			for key in &partition {
				let name = key.strip_prefix(&prefix).unwrap_or(key);
				let encoded = name.split('/').map(urlencode).collect::<Vec<_>>().join("/");
				let sent = format!("accounts/{}/{encoded}", urlencode(account.as_str()));
				Self::delete_key(inner.clone(), sent).await?;
				if is_payload(name) {
					removed += 1;
				}
			}
			Ok(removed)
		})
	}

	/// Delete the blobs of the shared pool older versions wrote whose
	/// `.owner` sidecar names `account`, with their `.type` and `.owner`
	/// sidecars. Say how many payloads went.
	pub(super) fn purge_shared(inner: Arc<Inner>, account: BlobAccount) -> BoxFuture<'static, u64> {
		Box::pin(async move {
			let mut removed = 0u64;
			// The shared pool: bare ids at the root. Each `.owner` is read, and
			// the blob goes only when it names this account.
			let owners = Self::list_keys(&inner, |key| shared_stem(key).is_some()).await?;
			for key in owners {
				let Some(id) = shared_stem(&key) else {
					continue;
				};
				let recorded = Self::get_key(inner.clone(), Self::shared_key(id, ".owner")).await?;
				if recorded.as_deref() != Some(account.as_str().as_bytes()) {
					continue;
				}
				for suffix in SUFFIXES {
					Self::delete_key(inner.clone(), Self::shared_key(id, suffix)).await?;
				}
				removed += 1;
			}
			Ok(removed)
		})
	}
}

/// The id of a shared `<id>.owner` key: no `/`, a UUID before the suffix.
fn shared_stem(key: &str) -> Option<Uuid> {
	if key.contains('/') {
		return None;
	}
	Uuid::parse_str(key.strip_suffix(".owner")?).ok()
}

/// Whether the object `name` of a partition is a payload, not a sidecar and
/// not the marker of the partition.
fn is_payload(name: &str) -> bool {
	!name.ends_with(".type")
		&& !name.ends_with(".owner")
		&& !name.contains('/')
		&& name != crate::api::jmap::blob_path::PARTITION_ID
}
