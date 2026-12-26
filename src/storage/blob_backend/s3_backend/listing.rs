//! Walking the bucket: `ListObjectsV2` over every page, the keys the caller
//! asks for.

use super::limits::read_capped;
use super::wire::{ListEntry, current_epoch, parse_list, urlencode};
use super::{BlobError, Inner, S3Backend, sigv4};

impl S3Backend {
	/// The keys of the bucket for which `keep` says yes, as the store lists
	/// them (decoded), in unspecified order. `ListObjectsV2` paginates: the
	/// walk goes on until the answer stops handing back a continuation token,
	/// within the limits of the backend (pages, keys kept, bytes a page).
	pub(super) async fn list_keys(
		inner: &Inner,
		keep: impl Fn(&str) -> bool,
	) -> Result<Vec<String>, BlobError> {
		let entries = Self::walk(inner, None, keep, false).await?;
		Ok(entries.into_iter().map(|entry| entry.key).collect())
	}

	/// The entries under `prefix` (a key as the store holds it, decoded),
	/// within the same limits as [`S3Backend::list_keys`]. The prefix is
	/// asked of the store, and checked again on what it answers.
	pub(super) async fn list_prefix(
		inner: &Inner,
		prefix: &str,
	) -> Result<Vec<ListEntry>, BlobError> {
		Self::walk(inner, Some(prefix), |key| key.starts_with(prefix), false).await
	}

	/// Ask the bucket for one key: whether it can be listed at all, without
	/// walking it. An error is the answer `list_keys` would have given.
	pub(super) async fn probe(inner: &Inner) -> Result<(), BlobError> {
		Self::walk(inner, None, |_| false, true).await.map(|_| ())
	}

	/// The walk behind `list_keys`, `list_prefix` and `probe`. A probe asks
	/// for a page of one key and stops after it.
	async fn walk(
		inner: &Inner,
		prefix: Option<&str>,
		keep: impl Fn(&str) -> bool,
		probe: bool,
	) -> Result<Vec<ListEntry>, BlobError> {
		let mut next_continuation: Option<String> = None;
		let mut out = Vec::new();
		let mut pages = 0usize;
		loop {
			pages += 1;
			if pages > inner.limits.pages {
				return Err(BlobError::Remote(format!(
					"the listing is longer than {} pages",
					inner.limits.pages
				)));
			}
			let host_header = Self::host_header(inner);
			// SigV4 signs the query with its names in order.
			let mut query = Vec::new();
			if let Some(token) = &next_continuation {
				query.push(format!("continuation-token={}", urlencode(token)));
			}
			query.push("list-type=2".to_string());
			if probe {
				query.push("max-keys=1".to_string());
			}
			if let Some(prefix) = prefix {
				query.push(format!("prefix={}", urlencode(prefix)));
			}
			let canonical_query = query.join("&");
			let url_with_query = format!(
				"{}/{}/?{canonical_query}",
				inner.endpoint.trim_end_matches('/'),
				inner.bucket,
			);
			let epoch = current_epoch();
			let (amz_date, date_stamp) = sigv4::timestamps(epoch);
			let payload_hash = sigv4::sha256_hex(&[]);
			let canonical_uri = format!("/{}/", inner.bucket);
			let canonical_headers = format!(
				"host:{host_header}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
			);
			let signed = "host;x-amz-content-sha256;x-amz-date";
			let canonical_request = format!(
				"GET\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed}\n{payload_hash}"
			);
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

			let response = inner
				.client
				.get(&url_with_query)
				.header("x-amz-date", &amz_date)
				.header(reqwest::header::AUTHORIZATION, &authorization)
				.header("x-amz-content-sha256", &payload_hash)
				.header(reqwest::header::HOST, &host_header)
				.send()
				.await
				.map_err(|error| BlobError::Remote(error.to_string()))?;
			if response.status() == reqwest::StatusCode::UNAUTHORIZED
				|| response.status() == reqwest::StatusCode::FORBIDDEN
			{
				return Err(BlobError::Auth);
			}
			if !response.status().is_success() {
				return Err(BlobError::Remote(format!("HTTP {}", response.status())));
			}
			let body_bytes = read_capped(response, inner.limits.listing).await?;
			let body = parse_list(&body_bytes)?;
			if probe {
				break;
			}
			for entry in body.contents {
				if !keep(&entry.key) {
					continue;
				}
				if out.len() >= inner.limits.keys {
					return Err(BlobError::Remote(format!(
						"the listing holds more than {} objects",
						inner.limits.keys
					)));
				}
				out.push(entry);
			}
			match body.next_continuation_token {
				// A token the peer hands back unchanged is a page that
				// never advances: the walk would not end.
				Some(token) if next_continuation.as_ref() == Some(&token) => {
					return Err(BlobError::Remote(
						"the listing repeats its continuation token".to_string(),
					));
				}
				Some(token) if !token.is_empty() => next_continuation = Some(token),
				_ => break,
			}
		}
		Ok(out)
	}
}
