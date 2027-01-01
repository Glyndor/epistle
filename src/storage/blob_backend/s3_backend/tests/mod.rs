pub use super::*;

pub(super) mod addressing;
pub(super) mod base;
mod identity;
mod listing;
pub(super) mod ownership;
pub(super) mod partitions;
pub(super) mod purge_encoded_name;
mod release;
mod removals;
mod upload_faults;
mod usage;

/// Whether the request names `bucket` in its host, which S3 reads as the
/// bucket and then takes the whole path as the key.
fn virtual_hosted(headers: &axum::http::HeaderMap, bucket: &str) -> bool {
	let host = headers
		.get(axum::http::header::HOST)
		.and_then(|value| value.to_str().ok())
		.unwrap_or_default();
	host.starts_with(&format!("{bucket}."))
}

/// The key S3 stores a request for `key` under in `bucket`.
fn stored_key(headers: &axum::http::HeaderMap, bucket: &str, key: &str) -> String {
	if virtual_hosted(headers, bucket) {
		format!("{bucket}/{key}")
	} else {
		key.to_string()
	}
}
