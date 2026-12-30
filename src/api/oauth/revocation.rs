//! Durable revocations, shared by processes through the existing locked store.
//! Only hashes of signed token IDs and expiry times reach disk.

use std::collections::HashMap;
use std::path::Path;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};

use crate::api::ApiState;
use crate::util::path_containment::contained;

const FILE: &str = "oauth_revocations.json";

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Revocations {
	revoked: HashMap<String, u64>,
}

fn id_hash(id: &str) -> String {
	crate::api::api_keys::sha256_hash(id)
}

/// Mark each of `revoked`, given as the key a token is kept under and its
/// expiry, as revoked until that expiry, in one locked write. Entries that
/// expired by `now` are dropped from the file.
pub(super) fn record(dir: &Path, revoked: &[(String, u64)], now: u64) -> std::io::Result<()> {
	let name = dir.join(FILE).display().to_string();
	crate::storage::locked::edit(
		&dir.join(FILE),
		|text| {
			serde_json::from_str::<Revocations>(text)
				.map_err(|error| crate::storage::unparsable::json_io_error(&name, &error))
		},
		|store| serde_json::to_string(store).map_err(std::io::Error::other),
		Revocations::default,
		|store| -> std::io::Result<()> {
			store.revoked.retain(|_, expiry| *expiry > now);
			for (key, expiry) in revoked {
				store.revoked.insert(key.clone(), *expiry);
			}
			Ok(())
		},
	)
	.map(|_| ())
	.map_err(|error| std::io::Error::other(format!("{error:?}")))
}

pub(super) fn is_live(dir: &Path, id: &str, now: u64) -> bool {
	// The file is a fixed name under the data dir; resolving it keeps it inside
	// that directory even when a link sits at the name.
	let Ok(path) = contained(dir, &dir.join(FILE)) else {
		return false;
	};
	match std::fs::read(path) {
		Ok(bytes) => match serde_json::from_slice::<Revocations>(&bytes) {
			Ok(store) => store
				.revoked
				.get(&id_hash(id))
				.is_none_or(|expiry| *expiry <= now),
			Err(_) => false,
		},
		Err(error) => error.kind() == std::io::ErrorKind::NotFound,
	}
}

/// RFC 7009: possession of a valid token permits revoking only that token.
/// Invalid/expired/already revoked tokens receive the same empty success body.
pub(super) async fn revoke(
	State(state): State<ApiState>,
	headers: HeaderMap,
	body: axum::body::Bytes,
) -> Response {
	let fields = super::parse_fields(&headers, &body);
	let Some(token) = fields.get("token") else {
		return super::oauth_error("invalid_request");
	};
	let Some(now) = std::time::SystemTime::now()
		.duration_since(std::time::UNIX_EPOCH)
		.ok()
		.map(|d| d.as_secs())
	else {
		return super::oauth_error("server_error");
	};
	let Some(claims) = state.authz().and_then(|a| a.access_claims(token, now)) else {
		// Not an access token of this server: it may be a refresh token, whose
		// whole family ends with it (RFC 7009 section 2.1).
		if state.authz().is_some_and(|a| a.refresh_ttl.is_some())
			&& super::refresh::revoke(state.data_dir(), token, now).is_err()
		{
			return (
				StatusCode::SERVICE_UNAVAILABLE,
				axum::Json(serde_json::json!({"error": "temporarily_unavailable"})),
			)
				.into_response();
		}
		return StatusCode::OK.into_response();
	};
	let (Some(id), Some(expiry)) = (
		claims.string("jti"),
		claims.raw.get("exp").and_then(serde_json::Value::as_u64),
	) else {
		return StatusCode::OK.into_response();
	};
	if record(state.data_dir(), &[(id_hash(id), expiry)], now).is_err() {
		return (
			StatusCode::SERVICE_UNAVAILABLE,
			axum::Json(serde_json::json!({"error": "temporarily_unavailable"})),
		)
			.into_response();
	}
	StatusCode::OK.into_response()
}
