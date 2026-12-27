//! Deleting what an account owns from the bucket: the objects of its
//! partition, and the shared keys older versions wrote whose `.owner` sidecar
//! names it. A listing that fails, or one past the limits of the backend, is
//! an error and stops the deletion: a bucket that could not be walked is not
//! an empty one.
//!
//! The two passes are separate on purpose: a partition that records another
//! account's identifier is not this account's to clear, while the shared pool
//! is keyed by the name of the account and is. Keys an older release wrote
//! lead with the bucket name, and are removed under that name too.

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
			let legacy_prefix = Self::legacy_key(&inner, &prefix);
			let partition = Self::list_keys(&inner, |key| {
				key.starts_with(&prefix) || key.starts_with(&legacy_prefix)
			})
			.await?;
			// A blob that exists under both names is counted once.
			let mut payloads = std::collections::BTreeSet::new();
			for key in &partition {
				let name = key
					.strip_prefix(&prefix)
					.or_else(|| key.strip_prefix(&legacy_prefix))
					.unwrap_or(key.as_str());
				let encoded = key.split('/').map(urlencode).collect::<Vec<_>>().join("/");
				Self::delete_key(inner.clone(), encoded).await?;
				if is_payload(name) {
					payloads.insert(name.to_string());
				}
			}
			Ok(payloads.len() as u64)
		})
	}

	/// Delete the blobs of the shared pool older versions wrote whose
	/// `.owner` sidecar names `account`, with their `.type` and `.owner`
	/// sidecars. Say how many payloads went.
	pub(super) fn purge_shared(inner: Arc<Inner>, account: BlobAccount) -> BoxFuture<'static, u64> {
		Box::pin(async move {
			let mut removed = 0u64;
			// The shared pool: bare ids at the root, and the ones an older release
			// wrote under the bucket name. Each `.owner` is read, and the blob goes
			// only when it names this account.
			let owners = Self::list_keys(&inner, |key| shared_stem(&inner, key).is_some()).await?;
			for key in owners {
				let Some((prefix, id)) = shared_stem(&inner, &key) else {
					continue;
				};
				let recorded = Self::get_key(inner.clone(), format!("{prefix}{id}.owner")).await?;
				if recorded.as_deref() != Some(account.as_str().as_bytes()) {
					continue;
				}
				for suffix in SUFFIXES {
					Self::delete_key(inner.clone(), format!("{prefix}{id}{suffix}")).await?;
				}
				removed += 1;
			}
			Ok(removed)
		})
	}
}

/// The id of a shared `<id>.owner` key, as it is spelled, and the prefix it is stored under:
/// nothing, or `<bucket>/` for a key an older release wrote. A key of any
/// other shape, a partition's included, is not a shared key.
fn shared_stem(inner: &Inner, key: &str) -> Option<(String, String)> {
	let legacy = S3Backend::legacy_key(inner, "");
	let (prefix, name) = match key.strip_prefix(&legacy) {
		Some(name) => (legacy, name),
		None => (String::new(), key),
	};
	if name.contains('/') {
		return None;
	}
	let stem = name.strip_suffix(".owner")?;
	Uuid::parse_str(stem).ok()?;
	// The stem is kept as the bucket spells it: the objects are named by it.
	Some((prefix, stem.to_string()))
}

/// Whether the object `name` of a partition is a payload, not a sidecar and
/// not the marker of the partition.
fn is_payload(name: &str) -> bool {
	!name.ends_with(".type")
		&& !name.ends_with(".owner")
		&& !name.contains('/')
		&& name != crate::api::jmap::blob_path::PARTITION_ID
}
