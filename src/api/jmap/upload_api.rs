//! The JMAP blob upload endpoint.

use super::*;
use crate::directory_store::AccountId;
use crate::storage::blob_usage::Charge;
use crate::storage::{BlobAccount, BlobBackend, BlobError};

/// The account a blob route was asked for, as the request first found it.
#[derive(Clone)]
pub(super) struct Reached {
	/// The name of the account, which the blobs are kept under.
	pub(super) name: String,
	/// The identifier the account held when the request named it, or the one
	/// the request asked by. The account that takes the name after a removal
	/// holds another, so a request that waited does not reach it.
	pinned: Option<AccountId>,
}

/// The answer for an account that does not exist, that the credential does not
/// reach, or that the request named by an identifier it no longer holds. The
/// three read the same.
fn account_not_found() -> Box<axum::response::Response> {
	Box::new(jmap_error(
		StatusCode::NOT_FOUND,
		"notFound",
		"account not found",
	))
}

/// Whether the accounts file stayed locked past the bounded wait, as opposed
/// to a file that cannot be read or parsed.
fn lock_busy(error: &crate::directory_store::StoreError) -> bool {
	matches!(
		error,
		crate::directory_store::StoreError::Io(io) if crate::storage::lock::is_busy(io)
	)
}

/// Why an upload is refused after its write. `Gone`: the account is gone or
/// going, 404, and its partition may be released. `Busy`: its accounts stayed
/// locked past the bounded wait, 500; the account may be alive, so its marker
/// stays. Both carry the answer to give.
enum Refusal {
	Gone(Box<axum::response::Response>),
	Busy(Box<axum::response::Response>),
}

/// The account `raw` names in the URL of a blob route, by its identifier or,
/// as older clients stored it, by its name, when `principal` reaches it, or
/// the answer to give instead.
pub(super) fn reach(
	state: &ApiState,
	principal: &Principal,
	raw: &str,
) -> Result<Reached, Box<axum::response::Response>> {
	let target = state
		.store()
		.resolve_wire(raw)
		.map_err(|_| account_not_found())?;
	let view = state
		.accounts()
		.into_iter()
		.find(|view| view.name == target.name())
		.ok_or_else(account_not_found)?;
	let asked_for_it = target.id().is_none_or(|id| view.id == Some(id));
	if !asked_for_it || !principal.admits_account(&view.name, &view.addresses) {
		return Err(account_not_found());
	}
	Ok(Reached {
		pinned: target.id().or(view.id),
		name: view.name,
	})
}

impl Reached {
	/// What a client is shown for the account: its identifier as the request
	/// first found it, not the one the name holds by the time of the answer.
	fn shown(&self) -> String {
		crate::directory_store::wire_id(&self.name, self.pinned)
	}
}

/// Whether the credential that opened a blob request is still good and still
/// reaches `account` as it is now, and the account is still the one the
/// request found, or the answer to give instead.
pub(super) fn recheck(
	state: &ApiState,
	auth: &MatchedAuth,
	principal: &Principal,
	account: &Reached,
) -> Result<(), Box<axum::response::Response>> {
	if !super::websocket::credential_still_valid(state, auth, principal) {
		return Err(Box::new(
			crate::api::error::ApiError::credential_no_longer_valid().into_response(),
		));
	}
	let reached = state.accounts().into_iter().any(|view| {
		view.name == account.name
			&& account.pinned.is_none_or(|id| view.id == Some(id))
			&& principal.admits_account(&view.name, &view.addresses)
	});
	if reached {
		Ok(())
	} else {
		Err(account_not_found())
	}
}

/// Whether the account `partition` was made for is still the one stored under
/// its name, not under removal, or the refusal to give instead. A removal
/// reserves the account before it purges, and the account stays listed until
/// the removal ends: the removal's mark is asked for here, and the identifier
/// the name holds now.
fn stored_still(state: &ApiState, named: &Reached, id: Option<AccountId>) -> Result<(), Refusal> {
	// Three answers. The account is gone or going: 404. The accounts file
	// stays locked past the bounded wait: 500, since the account may be alive
	// and the client tries again; this upload's blob is removed. The accounts
	// cannot be read or parsed: the blob is kept. A credential that changed is
	// not a reason to refuse.
	let store = state.store();
	let held = match store.hold_accounts_bounded() {
		Ok(held) => held,
		Err(error) if lock_busy(&error) => {
			tracing::warn!(%error, "the accounts are busy after an upload; the upload is refused");
			return Err(Refusal::Busy(Box::new(jmap_error(
				StatusCode::INTERNAL_SERVER_ERROR,
				"serverFail",
				"cannot store blob",
			))));
		}
		Err(error) => {
			tracing::warn!(%error, "cannot read the accounts after an upload; the blob is kept");
			return Ok(());
		}
	};
	let gone = held.removal_pending(&named.name)
		|| match id {
			Some(id) => store.account_id(&named.name) != Some(id),
			None => !store.account_known(&named.name),
		};
	if gone {
		return Err(Refusal::Gone(account_not_found()));
	}
	Ok(())
}

/// `POST /jmap/upload/{accountId}` (RFC 8620 §6.1): store an uploaded blob and
/// return its id, type and size. Blobs live in the account's partition,
/// `<data_dir>/blobs/accounts/<account>/`. `accountId` is the account's
/// identifier, or its name.
pub async fn upload(
	State(state): State<ApiState>,
	Extension(auth): Extension<MatchedAuth>,
	Path(account): Path<String>,
	request: axum::extract::Request,
) -> impl IntoResponse {
	let principal = Principal::for_token(&state, &auth);
	// `Write` scope: a read-only key must not be able to fill the quota or
	// the blob store with arbitrary bytes.
	if state
		.require_scope_for_principal(&principal, Scope::MailWrite)
		.is_err()
	{
		return jmap_error(StatusCode::UNAUTHORIZED, "forbidden", "missing write scope");
	}
	// The URL names the account by its identifier or, as older clients stored
	// it, by its name. The identifier is kept to the end: the body may take
	// as long as the client wishes, and the name may go to another account
	// meanwhile.
	let named = match reach(&state, &principal, &account) {
		Ok(named) => named,
		Err(refused) => return *refused,
	};
	let account = named.name.clone();
	let Some(slot) = CallerSlot::take(
		&state,
		&principal,
		Work::Upload,
		limits::MAX_CONCURRENT_UPLOAD,
	) else {
		let problem =
			limits::too_many_concurrent("maxConcurrentUpload", limits::MAX_CONCURRENT_UPLOAD);
		return (StatusCode::TOO_MANY_REQUESTS, Json(problem)).into_response();
	};
	let headers = request.headers().clone();
	// The route caps the body at the advertised maxSizeUpload; anything
	// larger is answered with the spec's limit error (RFC 8620 §6.1) rather
	// than a transport-level 413.
	let body = match axum::body::Bytes::from_request(request, &()).await {
		Ok(body) => body,
		Err(rejection) if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE => {
			let problem = limits::upload_too_large();
			return (StatusCode::PAYLOAD_TOO_LARGE, Json(problem)).into_response();
		}
		Err(rejection) => return rejection.into_response(),
	};
	// The body may have taken as long as the client wished: the credential, its
	// reach over the account and the identifier of the account are asked again
	// before anything is reserved or stored.
	if let Err(refused) = recheck(&state, &auth, &principal, &named) {
		return *refused;
	}
	// The size cap of this account, its tenant and its domains, below the
	// server's `maxSizeUpload`.
	if let Err(reached) = state
		.store()
		.handle()
		.current()
		.admit_message(&account, body.len() as u64)
	{
		reached.log(&account);
		let problem = limits::upload_over_cap(&reached);
		return (StatusCode::PAYLOAD_TOO_LARGE, Json(problem)).into_response();
	}
	// Enforce the account's storage quota before persisting (RFC 8620 §6.1:
	// upload may be refused once a limit is reached). A configured limit is the
	// hard cap; 0 means unlimited. Fail closed — reject when the blob would push
	// usage over the limit. We answer with the JMAP limit error rather than a
	// bare 413: the type is `urn:ietf:params:jmap:error:limit` (the only limit
	// error core defines) and `limit: "storage"` names the resource that was
	// hit, distinguishing an over-quota rejection from the per-request
	// `maxSizeUpload` one above. The HTTP status is 507 Insufficient Storage,
	// the closest standard code for "would exceed the account's storage".
	//
	// The check reserves the bytes it admits instead of locking the account
	// over the write: the reservation counts against the next check of the
	// same account, so two uploads at the same moment cannot both pass it.
	// It is released when the upload ends, stored the blob or not, and
	// nothing is held while the blob is written — the backend may be remote
	// and slow, and a lock across it would hold up every delivery to the
	// account.
	let size = body.len() as u64;
	let account_addresses: Vec<String> = state
		.accounts()
		.into_iter()
		.find(|view| view.name == account)
		.map(|view| view.addresses)
		.unwrap_or_default();
	// With a remote backend the usage comes from a ledger built from the
	// listing of the store. An account whose first listing has not ended is
	// refused for now rather than admitted against a usage nobody knows.
	if !super::remote_usage::ready_for_upload(&state, &account, &account_addresses).await {
		return jmap_error(
			StatusCode::SERVICE_UNAVAILABLE,
			"serverUnavailable",
			"the storage used by the account is not known yet, try again later",
		);
	}
	let reservation = match state.quota_for_account(&account) {
		Some(limit) => {
			// Reserve, then read the usage, in that order: see `reserve`.
			let reservation = crate::smtp::quota::reserve(state.data_dir(), &account, size);
			let usage = match super::remote_usage::partition(&state, &account) {
				Some(partition) => {
					blobs::account_usage_of(state.data_dir(), &partition, state.crypto())
				}
				None => blobs::account_usage_bytes(state.data_dir(), &account, state.crypto()),
			};
			if usage.saturating_add(reservation.reserved()) > limit {
				return (
					StatusCode::INSUFFICIENT_STORAGE,
					Json(json!({
						"type": "urn:ietf:params:jmap:error:limit",
						"limit": "storage",
						"status": 507,
						"detail": "upload would exceed the account storage quota",
					})),
				)
					.into_response();
			}
			Some(reservation)
		}
		None => None,
	};
	// Per-tenant aggregate storage cap (RFC 8620 §6.1; the same JMAP limit
	// type as the per-account quota above). Sits on top of the per-account
	// limit; either can fail and the rejection looks the same to the client.
	// Empty `tenant_limits` is the identity, no extra work.
	// The size is reserved against the tenant before its usage is read and
	// stays reserved until the blob is stored, like the account's own.
	let tenant_reservation = match state.tenant_limits().reserve_aggregate_quota(
		state.store(),
		state.data_dir(),
		state.crypto(),
		&account_addresses,
		size,
	) {
		Ok(reservation) => reservation,
		Err(message) => {
			return (
				StatusCode::INSUFFICIENT_STORAGE,
				Json(json!({
					"type": "urn:ietf:params:jmap:error:limit",
					"limit": "tenant_storage",
					"status": 507,
					"detail": message,
				})),
			)
				.into_response();
		}
	};
	// The blob's media type is the request Content-Type, echoed back and
	// persisted so downloads serve it (RFC 8620 §6.1).
	let content_type = headers
		.get(header::CONTENT_TYPE)
		.and_then(|value| value.to_str().ok())
		.filter(|value| !value.is_empty())
		.unwrap_or(DEFAULT_BLOB_TYPE)
		.to_string();
	// Minted as a `Uuid` and kept as one: the string form is only for the
	// response body, so nothing downstream can be handed a path fragment.
	let blob_id = uuid::Uuid::now_v7();
	// Encrypt the blob payload at rest like stored mail; the `.type` and
	// `.owner` sidecars stay plaintext metadata.
	let stored = match state.crypto().encode_for_account(&account, &body) {
		Ok(stored) => stored,
		Err(_) => {
			return jmap_error(
				StatusCode::INTERNAL_SERVER_ERROR,
				"serverFail",
				"cannot store blob",
			);
		}
	};
	// The blob goes into the account's partition. An account whose name is
	// not one plain path component cannot have one, so the upload fails
	// rather than landing anywhere shared. The partition carries the
	// identifier the account holds, so that the account that takes the name
	// later does not read what this one wrote.
	let backend = state.blob_backend();
	let Some(partition) =
		crate::storage::BlobAccount::new_with_id(&account, state.store().account_id(&account))
	else {
		return jmap_error(
			StatusCode::INTERNAL_SERVER_ERROR,
			"serverFail",
			"cannot store blob",
		);
	};
	// Asked once more right before the write, now that everything the write
	// needed has been prepared. A removal that lands while the backend writes
	// is not excluded: that takes a guard held across the backend's await, and
	// the removal's lock is not one a slow backend may hold. The answer below
	// names the account the request found, not the one that took its name.
	if let Err(refused) = recheck(&state, &auth, &principal, &named) {
		return *refused;
	}
	// With a remote backend the blob is recorded in the ledger before its
	// write starts, so that a write whose end is not recorded stays counted.
	// When that record fails nothing is written.
	let remote = backend.keeps_remotely();
	let charge = if remote {
		let bytes = stored.len() + content_type.len() + partition.as_str().len();
		let limited = super::remote_usage::is_limited(&state, &account, &account_addresses);
		let charge = Charge::new(state.data_dir(), &partition, blob_id, bytes as u64, limited);
		match charge.intend().await {
			Ok(charge) => Some(charge),
			Err(error) => {
				tracing::warn!(%error, "cannot record a blob in the usage ledger");
				return jmap_error(
					StatusCode::INTERNAL_SERVER_ERROR,
					"serverFail",
					"cannot store blob",
				);
			}
		}
	} else {
		None
	};
	// Asked again once the payload is written, in the task that writes it, so
	// that a removal which reserved the account while the write waited is seen
	// whether or not the client is still there.
	let still = {
		let (state, named) = (state.clone(), named.clone());
		let id = partition.id();
		move || stored_still(&state, &named, id)
	};
	let write = write_blob(
		std::sync::Arc::clone(backend),
		partition,
		blob_id,
		stored,
		content_type.clone(),
		charge,
		still,
		// Released when the write ends, not when the request does.
		(reservation, tenant_reservation, slot),
	);
	// The write goes on in its own task when the client goes away, for both
	// backends: a local write runs on a blocking thread that cannot be
	// cancelled, so its reservations and its slot must outlive the request.
	// A remote write is what the charge above follows, so that what is
	// charged is what the store was given.
	// A panicked task answers as a failed write.
	match tokio::spawn(write).await.unwrap_or(Ok(false)) {
		Ok(true) => {}
		Ok(false) => {
			return jmap_error(
				StatusCode::INTERNAL_SERVER_ERROR,
				"serverFail",
				"cannot store blob",
			);
		}
		Err(refused) => return *refused,
	}
	(
		StatusCode::OK,
		Json(json!({
			"accountId": named.shown(),
			"blobId": blob_id,
			"type": content_type,
			"size": body.len(),
		})),
	)
		.into_response()
}

/// Store the payload of a blob and its sidecars, and say whether all of them
/// were stored. `held` is kept until the ledger of the account has the blob.
///
/// A failed remote write removes what may have reached the store, since the
/// client is not told the id. The blob stays charged when that removal fails
/// too, until the next listing of the account.
///
/// Write the payload, its type and its owner, then ask whether the account is
/// still there (`still`), written or not: when `still` refuses, the refusal is
/// returned, whether or not the write worked. A refusal removes only the blob
/// written here. It never purges the partition: a purge removes every blob of
/// the partition, and a refusal does not say that the blobs of the account are
/// gone, only that this upload must not stay. The marker goes only through
/// `release_empty`, for a gone account, when no payload is left.
#[allow(clippy::too_many_arguments)]
async fn write_blob<H: Send + 'static>(
	backend: std::sync::Arc<dyn BlobBackend>,
	partition: BlobAccount,
	id: uuid::Uuid,
	payload: Vec<u8>,
	content_type: String,
	charge: Option<Charge>,
	still: impl FnOnce() -> Result<(), Refusal> + Send + 'static,
	held: H,
) -> Result<bool, Box<axum::response::Response>> {
	let put = backend.put(&partition, id, "", &payload).await;
	// The store refused the write, so it kept nothing. Any other failure may
	// have stored part of the payload, which is removed below when it can be.
	let refused = matches!(put, Err(BlobError::Auth));
	let written = put.is_ok()
		&& backend
			.put(&partition, id, ".type", content_type.as_bytes())
			.await
			.is_ok()
		&& blobs::write_blob_owner(&backend, id, &partition)
			.await
			.is_ok();
	let refusal = still().err();
	if let Some(refusal) = refusal {
		// This path never purges. A refusal says that the account is gone or
		// going, or that its accounts are busy, and nothing else: the blobs the
		// partition still holds may belong to a live account, or to the removal
		// that is still to run.
		// Only the blob written here is removed. The marker goes with it only
		// for a gone account, and only when no payload is left: `release_empty`
		// checks that itself. A busy account may be alive, so its marker stays.
		let (response, gone) = match refusal {
			Refusal::Gone(response) => (response, true),
			Refusal::Busy(response) => (response, false),
		};
		let removed_blob = removed(&backend, &partition, id).await;
		if gone
			&& removed_blob
			&& let Err(error) = backend.release_empty(&partition).await
		{
			tracing::warn!(%error, "cannot release the empty partition of a removed account");
		}
		if let Some(charge) = charge {
			let outcome = if removed_blob {
				charge.discard().await
			} else {
				charge.settle().await
			};
			if let Err(error) = outcome {
				tracing::warn!(%error, "cannot update the usage ledger; the next listing settles the blob");
			}
		}
		drop(held);
		return Err(response);
	}
	if let Some(charge) = charge {
		// A failed update leaves the intent in the ledger: the blob stays
		// counted until a listing settles it.
		let outcome = if !written && (refused || removed(&backend, &partition, id).await) {
			charge.discard().await
		} else {
			charge.settle().await
		};
		if let Err(error) = outcome {
			tracing::warn!(%error, "cannot update the usage ledger; the next listing settles the blob");
		}
	}
	drop(held);
	Ok(written)
}

/// Delete the payload and the sidecars of a blob, and say whether none is left.
async fn removed(
	backend: &std::sync::Arc<dyn BlobBackend>,
	partition: &BlobAccount,
	id: uuid::Uuid,
) -> bool {
	let mut gone = true;
	for suffix in crate::api::jmap::blob_path::SUFFIXES {
		gone &= backend.delete(partition, id, suffix).await.is_ok();
	}
	gone
}
