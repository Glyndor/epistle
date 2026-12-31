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

use std::collections::HashSet;
use std::sync::Arc;

use uuid::Uuid;

use super::wire::urlencode;
use super::{BlobAccount, BlobError, BoxFuture, Inner, S3Backend};
use crate::api::jmap::blob_path::SUFFIXES;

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
			// What an older release stored under the bucket name goes too.
			let prefix = format!("accounts/{}/", account.as_str());
			let legacy = Self::legacy_key(&inner, "");
			let mut removed = HashSet::new();
			let partition = Self::list_keys(&inner, |key| {
				current_name(&legacy, key).starts_with(&prefix)
			})
			.await?;
			for key in &partition {
				let current = current_name(&legacy, key);
				let name = current.strip_prefix(&prefix).unwrap_or(current);
				let encoded = name.split('/').map(urlencode).collect::<Vec<_>>().join("/");
				let mut sent = format!("accounts/{}/{encoded}", urlencode(account.as_str()));
				if current.len() != key.len() {
					sent = Self::legacy_key(&inner, &sent);
				}
				Self::delete_key(inner.clone(), sent).await?;
				if is_payload(name) {
					removed.insert(name.to_string());
				}
			}
			Ok(removed.len() as u64)
		})
	}

	/// Delete the blobs of the shared pool older versions wrote whose
	/// `.owner` sidecar names `account`, with their `.type` and `.owner`
	/// sidecars. Say how many payloads went.
	pub(super) fn purge_shared(inner: Arc<Inner>, account: BlobAccount) -> BoxFuture<'static, u64> {
		Box::pin(async move {
			let mut removed = 0u64;
			// The shared pool: bare ids at the root, and the same ids under the
			// bucket name. Each listed `.owner` is judged at its own location, and
			// only the blob of that location goes, when it names this account.
			let legacy = Self::legacy_key(&inner, "");
			let owners = Self::list_keys(&inner, |key| {
				shared_stem(current_name(&legacy, key)).is_some()
			})
			.await?;
			for key in &owners {
				let Some((prefix, stem)) = listed_owner(&legacy, key) else {
					continue;
				};
				let blob = format!("{prefix}{stem}");
				if !owned_at(&inner, &blob, &account).await? {
					continue;
				}
				for suffix in SUFFIXES {
					Self::delete_key(inner.clone(), format!("{blob}{suffix}")).await?;
				}
				removed += 1;
			}
			Ok(removed)
		})
	}
}

/// The key `key` without `legacy`, the bucket name an older release led its
/// keys with, when what follows is a key of this store. Any other key is
/// returned as it is.
pub(super) fn current_name<'a>(legacy: &str, key: &'a str) -> &'a str {
	key.strip_prefix(legacy)
		.filter(|rest| is_partition_key(rest) || shared_stem(rest).is_some())
		.unwrap_or(key)
}

/// Whether `key` has the whole shape of a partition key,
/// `accounts/<account>/<file>`. A bucket named `accounts` leads its old keys
/// with the same text the current ones start with, so the start of a key does
/// not say which of the two it is; the number of its segments does.
fn is_partition_key(key: &str) -> bool {
	key.strip_prefix("accounts/")
		.and_then(|rest| rest.split_once('/'))
		.is_some_and(|(_, file)| !file.contains('/'))
}

/// The id of a shared `<id>.owner` key: no `/`, a UUID before the suffix.
pub(super) fn shared_stem(key: &str) -> Option<Uuid> {
	if key.contains('/') {
		return None;
	}
	Uuid::parse_str(key.strip_suffix(".owner")?).ok()
}

/// The location of a listed shared `<id>.owner` key: the bucket-name prefix
/// it is stored under, empty at the root, and the id as the listing spells it.
pub(super) fn listed_owner(legacy: &str, key: &str) -> Option<(String, String)> {
	let name = current_name(legacy, key);
	shared_stem(name)?;
	let stem = name.strip_suffix(".owner")?;
	let prefix = &key[..key.len() - name.len()];
	Some((prefix.to_string(), stem.to_string()))
}

/// Whether the shared blob stored as `blob`, the id with the prefix of its
/// location, is `account`'s to remove: the `.owner` at that location names the
/// account, and the records of the location give the blob to it.
async fn owned_at(
	inner: &Arc<Inner>,
	blob: &str,
	account: &BlobAccount,
) -> Result<bool, BlobError> {
	let owner = S3Backend::get_key(inner.clone(), format!("{blob}.owner")).await?;
	if owner.as_deref() != Some(account.as_str().as_bytes()) {
		return Ok(false);
	}
	S3Backend::shared_is_ours(inner, blob, account).await
}

/// Whether the object `name` of a partition is a payload, not a sidecar and
/// not the marker of the partition.
pub(super) fn is_payload(name: &str) -> bool {
	!SUFFIXES[1..].iter().any(|suffix| name.ends_with(suffix))
		&& !name.contains('/')
		&& name != crate::api::jmap::blob_path::PARTITION_ID
}
