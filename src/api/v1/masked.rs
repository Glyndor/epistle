//! `/api/v1/accounts/{name}/masked`: list, create, update, delete masked
//! email addresses for one account. Read scope for the listing, write scope
//! for create/update/delete (the middleware already enforces the path-based
//! scope; a per-handler scope check would only matter for an ambiguous POST,
//! which this route is not). A key confined to domains does not write the
//! addresses of an administrator account.

use axum::Extension;
use axum::Json;
use axum::extract::{Path, State};
use serde::{Deserialize, Serialize};

use crate::api::Principal;
use crate::api::audit::{self, AuditEvent};
use crate::api::error::ApiError;
use crate::api::state::{ApiState, ClientIp, MatchedAuth};

use super::accounts::require_admin_write;
use super::scope::account_in_scope;
use crate::directory_store::{MaskedAddressView, StoreError};

/// One row of [`list`]'s response, plus `created` for symmetry with the
/// other endpoints.
#[derive(Serialize)]
pub struct ListResponse {
	addresses: Vec<MaskedAddressView>,
}

/// `GET /api/v1/accounts/{name}/masked`: list every masked address the
/// account owns. Sorted by creation time so the listing is stable.
pub async fn list(
	State(state): State<ApiState>,
	Extension(auth): Extension<MatchedAuth>,
	Path(name): Path<String>,
) -> Result<Json<ListResponse>, ApiError> {
	let principal = Principal::for_token(&state, &auth);
	account_in_scope(&state, &principal, &name)?;
	Ok(Json(ListResponse {
		addresses: state.store().list_masked(&name),
	}))
}

#[derive(Deserialize)]
pub struct CreateRequest {
	/// Human-readable label. The address's local part is `<label-slug>.<8
	/// random base32 chars>`; the label itself is preserved verbatim for
	/// display.
	label: String,
}

#[derive(Serialize)]
pub struct CreatedResponse {
	address: String,
}

/// `POST /api/v1/accounts/{name}/masked`: mint a new masked address. The
/// server picks the random suffix; the client only supplies the label.
/// Replies `201 Created` with the freshly minted address.
pub async fn create(
	State(state): State<ApiState>,
	Extension(client_ip): Extension<ClientIp>,
	Extension(auth): Extension<MatchedAuth>,
	Path(name): Path<String>,
	Json(request): Json<CreateRequest>,
) -> Result<(axum::http::StatusCode, Json<CreatedResponse>), ApiError> {
	let principal = Principal::for_token(&state, &auth);
	account_in_scope(&state, &principal, &name)?;
	require_admin_write(&state, &principal, &name)?;
	let domain = pick_domain(&state, &name)?;
	let now = unix_now();
	let entry = state
		.store()
		.add_masked(&name, &request.label, &domain, now)
		.map_err(map_store_error)?;
	audit::log_privilege_change(AuditEvent::MaskedCreated, &name, client_ip.0);
	Ok((
		axum::http::StatusCode::CREATED,
		Json(CreatedResponse {
			address: entry.address,
		}),
	))
}

#[derive(Deserialize)]
pub struct UpdateRequest {
	enabled: bool,
}

#[derive(Serialize)]
pub struct UpdatedResponse {
	address: String,
	enabled: bool,
}

/// `PATCH /api/v1/accounts/{name}/masked/{address}`: toggle `enabled`.
/// `404` when the address is unknown or belongs to a different account,
/// matching `DELETE`.
pub async fn update(
	State(state): State<ApiState>,
	Extension(client_ip): Extension<ClientIp>,
	Extension(auth): Extension<MatchedAuth>,
	Path((name, address)): Path<(String, String)>,
	Json(request): Json<UpdateRequest>,
) -> Result<Json<UpdatedResponse>, ApiError> {
	let principal = Principal::for_token(&state, &auth);
	account_in_scope(&state, &principal, &name)?;
	require_admin_write(&state, &principal, &name)?;
	state
		.store()
		.set_masked_enabled(&name, &address, request.enabled)
		.map_err(map_store_error)?;
	audit::log_privilege_change(AuditEvent::MaskedUpdated, &name, client_ip.0);
	Ok(Json(UpdatedResponse {
		address,
		enabled: request.enabled,
	}))
}

#[derive(Serialize)]
pub struct RemovedResponse {
	removed: String,
}

/// `DELETE /api/v1/accounts/{name}/masked/{address}`: remove the masked
/// address. `404` when the address is unknown or owned by a different
/// account.
pub async fn remove(
	State(state): State<ApiState>,
	Extension(client_ip): Extension<ClientIp>,
	Extension(auth): Extension<MatchedAuth>,
	Path((name, address)): Path<(String, String)>,
) -> Result<Json<RemovedResponse>, ApiError> {
	let principal = Principal::for_token(&state, &auth);
	account_in_scope(&state, &principal, &name)?;
	require_admin_write(&state, &principal, &name)?;
	state
		.store()
		.remove_masked(&name, &address)
		.map_err(map_store_error)?;
	audit::log_privilege_change(AuditEvent::MaskedRemoved, &name, client_ip.0);
	Ok(Json(RemovedResponse { removed: address }))
}

/// The domain a mask for `account` lives under: the domain of the account's
/// own first address. `domains` is a list, and accounts are keyed by full
/// address, so taking `domains[0]` would hand every account on every domain a
/// mask under whichever domain happens to be configured first — and drop all
/// of them the day that domain is removed. The first configured domain is
/// only a fallback for an account that has no address of its own.
fn pick_domain(state: &ApiState, account: &str) -> Result<String, ApiError> {
	let domain = state
		.store()
		.account_views()
		.into_iter()
		.find(|(name, _, _)| name == account)
		.and_then(|(_, addresses, _)| addresses.first().cloned())
		.and_then(|address| {
			address
				.rsplit_once('@')
				.map(|(_, domain)| domain.to_string())
		})
		.or_else(|| state.domains().first().cloned())
		.ok_or_else(|| ApiError::invalid_input("No domain configured for masked addresses."))?;
	if state
		.disabled_domains()
		.iter()
		.any(|disabled| disabled.eq_ignore_ascii_case(&domain))
	{
		return Err(ApiError::conflict(format!(
			"masked addresses cannot be created for disabled domain {domain}"
		)));
	}
	Ok(domain)
}

/// Map a [`StoreError`] from a masked write to the API surface.
fn map_store_error(error: StoreError) -> ApiError {
	match error {
		StoreError::Invalid(message) => ApiError::invalid_input(&message),
		StoreError::Duplicate(_) => ApiError::invalid_input("address already exists"),
		// A masked `NotFound` is the address being absent or owned by
		// someone else — both collapse to `404` so the endpoint never
		// reveals cross-account addresses.
		StoreError::NotFound(_) => ApiError::not_found("no such masked address"),
		StoreError::LimitReached { max } => {
			ApiError::conflict(format!("masked-address limit ({max}) reached for account"))
		}
		StoreError::Capped(reached) => ApiError::limit_reached(&reached),
		// A masked write never adds an account, so the tenant's account cap
		// cannot be the one that stopped it.
		StoreError::TenantCapped(message) => ApiError::conflict(message),
		StoreError::Io(_) => ApiError::internal(),
		StoreError::BayesPurge { .. } => ApiError::internal(),
		StoreError::BeingRemoved(name) => {
			ApiError::conflict(format!("account {name} is being removed"))
		}
	}
}

fn unix_now() -> u64 {
	std::time::SystemTime::now()
		.duration_since(std::time::UNIX_EPOCH)
		.map(|duration| duration.as_secs())
		.unwrap_or(0)
}
