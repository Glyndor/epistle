//! Object-level verbs: one signed request per key for get, head, put and
//! delete.

use std::sync::Arc;

use super::limits::{read_capped, read_prefix};
use super::{BlobError, BoxFuture, Inner, S3Backend};

impl S3Backend {
	/// `GetObject` for one key: `None` on 404.
	pub(super) fn get_key(inner: Arc<Inner>, key: String) -> BoxFuture<'static, Option<Vec<u8>>> {
		Box::pin(async move {
			let url = Self::object_url(&inner, &key);
			let hdr = Self::signed_object_headers(&inner, "GET", &key, &[]);
			let response = inner
				.client
				.get(&url)
				.header("x-amz-date", &hdr.amz_date)
				.header(reqwest::header::AUTHORIZATION, &hdr.authorization)
				.header("x-amz-content-sha256", &hdr.payload_hash)
				.header(reqwest::header::HOST, &hdr.host)
				.send()
				.await
				.map_err(|error| BlobError::Remote(error.to_string()))?;
			let status = response.status();
			if status == reqwest::StatusCode::NOT_FOUND {
				return Ok(None);
			}
			if status == reqwest::StatusCode::UNAUTHORIZED
				|| status == reqwest::StatusCode::FORBIDDEN
			{
				return Err(BlobError::Auth);
			}
			if !status.is_success() {
				return Err(BlobError::Remote(format!("HTTP {status}")));
			}
			// A record is read no further than it is compared.
			let body = match super::super::record_cap(&key) {
				Some(cap) => read_prefix(response, cap + 1).await?,
				None => read_capped(response, inner.limits.object).await?,
			};
			Ok(Some(body))
		})
	}

	/// `HeadObject` for one key: whether it is there.
	pub(super) fn has_key(inner: Arc<Inner>, key: String) -> BoxFuture<'static, bool> {
		Box::pin(async move {
			let url = Self::object_url(&inner, &key);
			let hdr = Self::signed_object_headers(&inner, "HEAD", &key, &[]);
			let response = inner
				.client
				.head(&url)
				.header("x-amz-date", &hdr.amz_date)
				.header(reqwest::header::AUTHORIZATION, &hdr.authorization)
				.header("x-amz-content-sha256", &hdr.payload_hash)
				.header(reqwest::header::HOST, &hdr.host)
				.send()
				.await
				.map_err(|error| BlobError::Remote(error.to_string()))?;
			if response.status() == reqwest::StatusCode::NOT_FOUND {
				return Ok(false);
			}
			Self::check(response).map(|()| true)
		})
	}

	/// `PutObject` for one key.
	pub(super) fn put_key(
		inner: Arc<Inner>,
		key: String,
		payload: Vec<u8>,
	) -> BoxFuture<'static, ()> {
		Box::pin(async move {
			let url = Self::object_url(&inner, &key);
			let hdr = Self::signed_object_headers(&inner, "PUT", &key, &payload);
			let response = inner
				.client
				.put(&url)
				.header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
				.header("x-amz-date", &hdr.amz_date)
				.header(reqwest::header::AUTHORIZATION, &hdr.authorization)
				.header("x-amz-content-sha256", &hdr.payload_hash)
				.header(reqwest::header::HOST, &hdr.host)
				.body(payload)
				.send()
				.await
				.map_err(|error| BlobError::Remote(error.to_string()))?;
			Self::check(response)
		})
	}

	/// `DeleteObject` for one key; a missing key is success.
	pub(super) fn delete_key(inner: Arc<Inner>, key: String) -> BoxFuture<'static, ()> {
		Box::pin(async move {
			let url = Self::object_url(&inner, &key);
			let hdr = Self::signed_object_headers(&inner, "DELETE", &key, &[]);
			let response = inner
				.client
				.delete(&url)
				.header("x-amz-date", &hdr.amz_date)
				.header(reqwest::header::AUTHORIZATION, &hdr.authorization)
				.header("x-amz-content-sha256", &hdr.payload_hash)
				.header(reqwest::header::HOST, &hdr.host)
				.send()
				.await
				.map_err(|error| BlobError::Remote(error.to_string()))?;
			// 204 (Deleted) and 404 (NoSuchKey) are both success here:
			// `delete` is idempotent.
			let status = response.status();
			if status == reqwest::StatusCode::NOT_FOUND {
				return Ok(());
			}
			Self::check(response)
		})
	}
}
