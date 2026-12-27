//! `PUT /api/v1/accounts/{name}/display_name`: set or clear the person's
//! name of a dynamic account. The name is kept as given (trimmed); an empty
//! one clears it.

use axum::Extension;
use axum::Json;
use axum::extract::{Path, State};
use serde::{Deserialize, Serialize};

use super::accounts::{admits_admin_write, require_admin_write, require_in_scope, store_error};
use crate::api::Principal;
use crate::api::api_keys::Scope;
use crate::api::audit::{self, AuditEvent};
use crate::api::authorization::suspension::CREDENTIALS_OR_NAME;
use crate::api::error::ApiError;
use crate::api::state::{ApiState, ClientIp, MatchedAuth};

#[derive(Deserialize)]
pub struct SetDisplayName {
	display_name: String,
}

/// The stored display name, `null` when cleared.
#[derive(Serialize)]
pub struct DisplayName {
	display_name: Option<String>,
}

pub async fn set(
	State(state): State<ApiState>,
	Extension(client_ip): Extension<ClientIp>,
	Extension(auth): Extension<MatchedAuth>,
	Path(name): Path<String>,
	Json(request): Json<SetDisplayName>,
) -> Result<Json<DisplayName>, ApiError> {
	let principal = Principal::for_token(&state, &auth);
	require_in_scope(&state, &principal, &name)?;
	require_admin_write(&state, &principal, &name)?;
	// Every call writes the name, so a key confined to domains is refused
	// outright for a suspended account.
	if !principal.admits_suspended(state.store().is_disabled(&name)) {
		return Err(ApiError::forbidden(CREDENTIALS_OR_NAME));
	}
	let before = state.store().display_name(&name);
	// The reach was checked above; the key is read again and asked about the
	// account as it is when the name is written.
	let display_name = state
		.store()
		.set_display_name_if(&name, &request.display_name, |account| {
			let now = Principal::for_token(&state, &auth);
			now.admits_scope(Scope::ManageWrite)
				&& now.admits_account(&account.name, &account.addresses)
				&& admits_admin_write(&state, &now, &account.name)
				&& now.admits_suspended(account.disabled)
		})
		.map_err(store_error)?;
	// A PUT that sends the name already stored changes nothing and writes no
	// line.
	if before != display_name {
		audit::log_privilege_change(AuditEvent::DisplayNameChanged, &name, client_ip.0);
	}
	Ok(Json(DisplayName { display_name }))
}
