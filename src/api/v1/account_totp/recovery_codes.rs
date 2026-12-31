//! POST `/api/v1/accounts/{name}/totp/recovery-codes`.

use axum::Extension;
use axum::Json;
use axum::extract::{Path, State};
use axum::http::header::CACHE_CONTROL;
use axum::response::{IntoResponse, Response};
use serde::Serialize;

use super::{admit, no_account, not_written, still_admits};
use crate::api::audit::{self, AuditEvent, Carried};
use crate::api::error::ApiError;
use crate::api::state::{ApiState, ClientIp, MatchedAuth};
use crate::directory_store::Holder;

#[derive(Serialize)]
struct Replaced {
	/// Shown here and nowhere else.
	recovery_codes: Vec<String>,
}

/// Replace the recovery codes of `name`.
pub async fn recovery_codes(
	State(state): State<ApiState>,
	Extension(client_ip): Extension<ClientIp>,
	Extension(auth): Extension<MatchedAuth>,
	Path(name): Path<String>,
) -> Result<Response, ApiError> {
	// Taken before the decision, so that the write is made on the account it
	// was made about.
	let holder = state.store().holder_of(&name);
	admit(&state, &auth, &name)?;
	let holder = holder.ok_or_else(no_account)?;
	let carried = Carried::capture();
	let recovery_codes = state
		.gated_blocking(move |state| {
			let codes = replace(state, &auth, &holder, &name)?;
			carried.run(|| {
				audit::log_privilege_change(AuditEvent::TotpRecoveryReplaced, &name, client_ip.0);
			});
			Ok::<_, ApiError>(codes)
		})
		.await??;
	Ok((
		[(CACHE_CONTROL, "no-store")],
		Json(Replaced { recovery_codes }),
	)
		.into_response())
}

fn replace(
	state: &ApiState,
	auth: &MatchedAuth,
	holder: &Holder,
	name: &str,
) -> Result<Vec<String>, ApiError> {
	let account = state
		.store()
		.dynamic(name)
		.filter(|account| holder.is(account) && still_admits(state, auth, account))
		.ok_or_else(no_account)?;
	if account.totp_secret.is_none() {
		return Err(ApiError::conflict("The account has no second factor."));
	}
	let issued =
		crate::directory_store::issue_recovery_codes().map_err(|_| ApiError::internal())?;
	state
		.store()
		.replace_recovery_codes_if(name, issued, |account| {
			holder.is(account) && still_admits(state, auth, account)
		})
		.map(super::codes)
		.map_err(not_written)
}
