//! `/api/v1/accounts/{name}/archive`: list and restore archived messages.
//!
//! The archive exists only when `[storage] deleted_retention_days` is set to
//! a positive value; otherwise every route here returns `404 not_found` so a
//! client can tell the difference between "the archive is empty" and
//! "retention is off".

use axum::extract::{Path, State};
use axum::{Extension, Json};
use serde::Serialize;
use uuid::Uuid;

use crate::api::Principal;
use crate::api::audit::{self, AuditEvent};
use crate::api::error::ApiError;
use crate::api::state::{ApiState, ClientIp, MatchedAuth};
use crate::imap::archive;
use crate::util::path_component::AccountName;

use super::accounts::require_admin_write;
use super::scope::account_in_scope;

/// One entry in the archive listing. `mailbox` is the mailbox the message
/// was in when it was expunged; `deleted_at` is the unix time the archive
/// sidecar was written.
#[derive(Serialize)]
pub struct ArchiveEntry {
	id: Uuid,
	mailbox: String,
	deleted_at: u64,
}

/// The archive listing payload.
#[derive(Serialize)]
pub struct ArchiveListing {
	entries: Vec<ArchiveEntry>,
}

/// `GET /api/v1/accounts/{name}/archive`: every archived message for the
/// account, oldest first. Returns `404` when the archive directory does not
/// exist (retention is off, or the account has never received an expunge).
pub async fn list(
	State(state): State<ApiState>,
	Extension(auth): Extension<MatchedAuth>,
	Path(name): Path<String>,
) -> Result<Json<ArchiveListing>, ApiError> {
	let principal = Principal::for_token(&state, &auth);
	account_in_scope(&state, &principal, &name)?;
	if !account_known(&state, &name) {
		return Err(ApiError::not_found("no such account"));
	}
	// A name that is not a plain directory name answers as an unknown account.
	let account = AccountName::new(&name).map_err(|_| ApiError::not_found("no such account"))?;
	let entries = account
		.root(state.data_dir())
		.and_then(|root| archive::list(&root))
		.map_err(|error| ApiError::not_found(&format!("archive not available: {error}")))?;
	let entries = entries
		.into_iter()
		.map(|entry| ArchiveEntry {
			id: entry.id,
			mailbox: entry.mailbox,
			deleted_at: entry.deleted_at,
		})
		.collect();
	Ok(Json(ArchiveListing { entries }))
}

/// The response body for `POST .../archive/{id}/restore`.
#[derive(Serialize)]
pub struct Restored {
	id: Uuid,
	restored_to: String,
}

/// `POST /api/v1/accounts/{name}/archive/{id}/restore`: re-append the
/// archived message to its original mailbox, or to `INBOX` when that
/// mailbox no longer exists, then remove it from the archive. On an
/// administrator account only an unrestricted key restores (`403` otherwise).
pub async fn restore(
	State(state): State<ApiState>,
	Extension(client_ip): Extension<ClientIp>,
	Extension(auth): Extension<MatchedAuth>,
	Path((name, id)): Path<(String, Uuid)>,
) -> Result<Json<Restored>, ApiError> {
	let principal = Principal::for_token(&state, &auth);
	account_in_scope(&state, &principal, &name)?;
	require_admin_write(&state, &principal, &name)?;
	if !account_known(&state, &name) {
		return Err(ApiError::not_found("no such account"));
	}
	let restored_to = archive::restore(state.data_dir(), &name, id, state.crypto())
		.map_err(|error| ApiError::not_found(&format!("cannot restore: {error}")))?;
	audit::log_privilege_change(AuditEvent::ArchiveRestored, &name, client_ip.0);
	Ok(Json(Restored { id, restored_to }))
}

/// Whether `name` is a known account (either configured or dynamic).
fn account_known(state: &ApiState, name: &str) -> bool {
	state
		.store()
		.account_views()
		.into_iter()
		.any(|(n, _, _)| n == name)
}

#[cfg(test)]
mod tests;
