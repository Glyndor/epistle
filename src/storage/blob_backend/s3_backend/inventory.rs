//! What an account holds in the bucket: the blobs of its partition with their
//! sizes and dates, read from the listing of its prefix.

use std::collections::HashMap;
use std::sync::Arc;

use uuid::Uuid;

use super::{BlobAccount, BlobError, Inner, RemoteBlob, S3Backend};
use crate::storage::delivery_log::parse_rfc3339;

/// The objects of one blob, as the listing shows them.
#[derive(Default)]
struct Held {
	bytes: u64,
	/// The date of the payload, when the blob has one.
	payload: Option<Option<u64>>,
	/// The newest date of its sidecars.
	sidecar: Option<u64>,
}

impl S3Backend {
	/// The blobs of the partition of `account`, under the current prefix and
	/// under the one an older release stored them with. Sidecars left without
	/// their payload are shown as a blob too, so that expiry removes them.
	/// A partition that
	/// records another account's identifier holds none of this account's.
	pub(super) async fn inventory(
		inner: Arc<Inner>,
		account: BlobAccount,
	) -> Result<Vec<RemoteBlob>, BlobError> {
		if !Self::partition_is_ours(&inner, &account).await? {
			return Ok(Vec::new());
		}
		let prefix = format!("accounts/{}/", account.as_str());
		let older = Self::legacy_key(&inner, &prefix);
		let mut blobs: HashMap<Uuid, Held> = HashMap::new();
		for prefix in [prefix, older] {
			for entry in Self::list_prefix(&inner, &prefix).await? {
				let Some(name) = entry.key.strip_prefix(&prefix) else {
					continue;
				};
				let sidecar = name
					.strip_suffix(".type")
					.or_else(|| name.strip_suffix(".owner"));
				let Ok(id) = Uuid::parse_str(sidecar.unwrap_or(name)) else {
					continue;
				};
				let held = blobs.entry(id).or_default();
				held.bytes = held.bytes.saturating_add(entry.size);
				let modified = entry
					.last_modified
					.as_deref()
					.and_then(|text| parse_rfc3339(text).ok());
				if sidecar.is_some() {
					held.sidecar = held.sidecar.max(modified);
				} else {
					let newest = held.payload.get_or_insert(None);
					*newest = (*newest).max(modified);
				}
			}
		}
		Ok(blobs
			.into_iter()
			.map(|(id, held)| RemoteBlob {
				id,
				bytes: held.bytes,
				modified: held.payload.unwrap_or(held.sidecar),
			})
			.collect())
	}
}
