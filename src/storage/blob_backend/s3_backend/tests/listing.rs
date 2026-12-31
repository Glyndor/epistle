//! The listing of the mock: the keys under a prefix with their sizes and
//! dates, in pages, and the two ways a store fails to give it.

use std::collections::HashMap;

use super::base::Shared;
use super::virtual_hosted;
use axum::extract::{Path, Query, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};

pub(super) async fn list_objects(
	State(state): State<Shared>,
	Path(bucket): Path<String>,
	headers: HeaderMap,
	RawQuery(query): RawQuery,
	Query(params): Query<HashMap<String, String>>,
) -> (StatusCode, axum::Json<serde_json::Value>) {
	// S3 reads a bucket named in the host as an object called `<bucket>/`,
	// which does not exist: the listing is refused.
	if virtual_hosted(&headers, &bucket) {
		return (
			StatusCode::NOT_FOUND,
			axum::Json(serde_json::json!({"Code": "NoSuchKey"})),
		);
	}
	let hang = {
		let mut s = state.lock().unwrap();
		s.listings += 1;
		s.hang_listing
	};
	if hang {
		std::future::pending::<()>().await;
	}
	let mut s = state.lock().unwrap();
	s.last_headers = headers;
	s.last_method = "GET".to_string();
	s.last_query = query.unwrap_or_default();
	if s.fail_listing {
		return (
			StatusCode::INTERNAL_SERVER_ERROR,
			axum::Json(serde_json::json!({"Code": "InternalError"})),
		);
	}
	// The continuation token is the last key of the page before.
	let prefix = params.get("prefix").map_or("", String::as_str);
	let after = params.get("continuation-token");
	let mut keys: Vec<&String> = s
		.objects
		.keys()
		.filter(|key| key.starts_with(prefix) && after.is_none_or(|after| *key > after))
		.collect();
	keys.sort();
	let truncated = s.page_size > 0 && keys.len() > s.page_size;
	if truncated {
		keys.truncate(s.page_size);
	}
	let contents: Vec<serde_json::Value> = keys
		.iter()
		.map(|key| {
			let mut entry = serde_json::json!({
				"Key": key,
				"Size": s.objects[key.as_str()].bytes.len(),
			});
			if let Some(modified) = s.modified.get(key.as_str()) {
				entry["LastModified"] = serde_json::json!(modified);
			}
			entry
		})
		.collect();
	let mut answer = serde_json::json!({"Contents": contents, "IsTruncated": truncated});
	if truncated && let Some(last) = keys.last() {
		answer["NextContinuationToken"] = serde_json::json!(last);
	}
	if s.fail_after_listing {
		s.fail_listing = true;
	}
	for gone in std::mem::take(&mut s.gone_after_listing) {
		s.objects.remove(&gone);
	}
	(StatusCode::OK, axum::Json(answer))
}
