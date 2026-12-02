//! JMAP blob downloads scoped to the owning message or upload account.

use axum::extract::{Extension, Path, State};
use axum::http::{StatusCode, header};
use axum::response::IntoResponse;

use super::super::Principal;
use super::super::state::MatchedAuth;
use super::{ApiState, DEFAULT_BLOB_TYPE, blobs, jmap_error, objects, sieve_blob};

/// `GET /jmap/download/{accountId}/{blobId}/{name}` (RFC 8620 §6.2): return the
/// transfer-decoded bytes of a MIME leaf, a stored message or an uploaded blob.
/// `accountId` is the account's identifier, or its name.
pub async fn download(
	State(state): State<ApiState>,
	Extension(auth): Extension<MatchedAuth>,
	Path((account, blob_id, _name)): Path<(String, String, String)>,
) -> impl IntoResponse {
	let principal = Principal::for_token(&state, &auth);
	// The URL names the account by its identifier or, as older clients stored
	// it, by its name.
	let Some(account) = state.store().resolve_wire_id(&account) else {
		return jmap_error(StatusCode::NOT_FOUND, "notFound", "account not found");
	};
	let Some(view) = state.accounts().into_iter().find(|a| a.name == account) else {
		return jmap_error(StatusCode::NOT_FOUND, "notFound", "account not found");
	};
	if !principal.admits_account(&view.name, &view.addresses) {
		return jmap_error(StatusCode::NOT_FOUND, "notFound", "account not found");
	}
	// A script's content is a blob of the account's script store.
	if let Some(bytes) = sieve_blob::content(state.data_dir(), &account, &blob_id) {
		return ([(header::CONTENT_TYPE, sieve_blob::MEDIA_TYPE)], bytes).into_response();
	}
	let (message_id, part_id) = blob_id
		.split_once('.')
		.map_or((blob_id.as_str(), None), |(message, part)| {
			(message, Some(part))
		});
	let stored_message =
		objects::find_email_raw(state.data_dir(), &account, message_id, state.crypto()).and_then(
			|bytes| match part_id {
				Some(part_id) => objects::mime::part_blob(&bytes, part_id),
				None => Some((DEFAULT_BLOB_TYPE.to_owned(), bytes)),
			},
		);
	let blob = if stored_message.is_some() {
		stored_message
	} else if let Some(bytes) =
		blobs::read_blob(state.blob_backend(), &account, &blob_id, state.crypto()).await
	{
		let content_type = blobs::read_blob_type(state.blob_backend(), &account, &blob_id)
			.await
			.unwrap_or_else(|| DEFAULT_BLOB_TYPE.to_owned());
		Some((content_type, bytes))
	} else {
		None
	};
	// The blob store may have taken its time: the credential and its reach are
	// asked again before the bytes are handed over.
	if let Err(refused) = super::upload_api::recheck(&state, &auth, &principal, &account) {
		return *refused;
	}
	match blob {
		Some((content_type, bytes)) => {
			([(header::CONTENT_TYPE, content_type)], bytes).into_response()
		}
		None => jmap_error(StatusCode::NOT_FOUND, "notFound", "blob not found"),
	}
}
