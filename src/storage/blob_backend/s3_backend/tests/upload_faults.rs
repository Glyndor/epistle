//! The `PUT` of the mock, and the ways a write fails or takes long.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};

use super::base::{Shared, StoredObject};
use super::stored_key;

pub(super) async fn put_object(
	State(state): State<Shared>,
	Path((bucket, key)): Path<(String, String)>,
	headers: HeaderMap,
	body: axum::body::Bytes,
) -> StatusCode {
	// The marker of a partition is not an object of a blob.
	let marker = key.ends_with("/account.id");
	let gate = {
		let mut s = state.lock().unwrap();
		let gate = s.put_gate.clone().filter(|_| !marker);
		if gate.is_some() {
			s.puts_waiting += 1;
		}
		gate
	};
	if let Some(gate) = gate {
		let _permit = gate.acquire().await;
	}
	let mut s = state.lock().unwrap();
	let stored = stored_key(&headers, &bucket, &key);
	s.last_headers = headers.clone();
	s.last_method = "PUT".to_string();
	s.calls.push(("PUT".to_string(), stored.clone()));
	s.objects.insert(
		stored,
		StoredObject {
			bytes: body.to_vec(),
		},
	);
	if key.ends_with(".owner-id") {
		for gone in std::mem::take(&mut s.gone_with_owner_id) {
			s.objects.remove(&gone);
		}
	}
	if marker {
		for gone in std::mem::take(&mut s.gone_with_marker) {
			s.objects.remove(&gone);
		}
	}
	if s.fail_put && !marker {
		return StatusCode::INTERNAL_SERVER_ERROR;
	}
	StatusCode::OK
}
