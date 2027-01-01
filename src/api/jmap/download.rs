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
	Path((account, blob_id, name)): Path<(String, String, String)>,
) -> impl IntoResponse {
	let principal = Principal::for_token(&state, &auth);
	// The URL names the account by its identifier or, as older clients stored
	// it, by its name.
	let named = match super::upload_api::reach(&state, &principal, &account) {
		Ok(named) => named,
		Err(refused) => return *refused,
	};
	let account = named.name.clone();
	// A script's content is a blob of the account's script store.
	if let Some(bytes) = sieve_blob::content(state.data_dir(), &account, &blob_id) {
		return download_response(sieve_blob::MEDIA_TYPE, &name, bytes);
	}
	let (message_id, part_id) = blob_id
		.split_once('.')
		.map_or((blob_id.as_str(), None), |(message, part)| {
			(message, Some(part))
		});
	let raw = objects::find_email_raw(state.data_dir(), &account, message_id, state.crypto());
	// A message that is there and was not read is not answered as missing.
	let unread = raw.is_none() && objects::may_exist(state.data_dir(), &account, [message_id]);
	let stored_message = raw.and_then(|bytes| match part_id {
		Some(part_id) => objects::mime::part_blob(&bytes, part_id),
		None => Some((DEFAULT_BLOB_TYPE.to_owned(), bytes)),
	});
	// The partition carries the identifier the account holds now. A name that
	// is not a valid partition has no uploaded blobs.
	let partition = super::remote_usage::partition(&state, &account);
	let blob = if stored_message.is_some() {
		stored_message
	} else if let Some(partition) = &partition
		&& let Some(bytes) =
			blobs::read_blob(state.blob_backend(), partition, &blob_id, state.crypto()).await
	{
		let content_type = blobs::read_blob_type(state.blob_backend(), partition, &blob_id)
			.await
			.unwrap_or_else(|| DEFAULT_BLOB_TYPE.to_owned());
		Some((content_type, bytes))
	} else {
		None
	};
	// The blob store may have taken its time: the credential and its reach are
	// asked again before the bytes are handed over.
	if let Err(refused) = super::upload_api::recheck(&state, &auth, &principal, &named) {
		return *refused;
	}
	match blob {
		Some((content_type, bytes)) => download_response(&content_type, &name, bytes),
		None if unread => jmap_error(
			StatusCode::INTERNAL_SERVER_ERROR,
			"serverFail",
			"the message could not be read",
		),
		None => jmap_error(StatusCode::NOT_FOUND, "notFound", "blob not found"),
	}
}

/// RFC 8620 section 6.2 asks that a Content-Disposition carry the name of the URL,
/// and RFC 8187 is its encoding.
fn attachment(name: &str) -> String {
	let component = name.rsplit(['/', '\\']).next().unwrap_or_default();
	if component.is_empty() || component == "." || component == ".." {
		return "attachment".to_owned();
	}
	let mut disposition = String::from("attachment; filename*=UTF-8''");
	for byte in component.bytes() {
		if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
			disposition.push(char::from(byte));
		} else {
			use std::fmt::Write as _;
			write!(disposition, "%{byte:02X}").expect("writing to a String cannot fail");
		}
	}
	disposition
}

fn download_response(content_type: &str, name: &str, bytes: Vec<u8>) -> axum::response::Response {
	(
		[
			(header::CONTENT_TYPE, content_type.to_owned()),
			(header::X_CONTENT_TYPE_OPTIONS, "nosniff".to_owned()),
			(header::CONTENT_DISPOSITION, attachment(name)),
		],
		bytes,
	)
		.into_response()
}
