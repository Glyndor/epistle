//! POST `/api/v1/accounts/{name}/totp/confirm`.

use axum::Extension;
use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::header::CACHE_CONTROL;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};

use super::{admit, no_account, not_written, reached, still_admits};
use crate::api::audit::{self, AuditEvent, Carried};
use crate::api::error::ApiError;
use crate::api::state::{ApiState, ClientIp, MatchedAuth};
use crate::directory_store::{Holder, RECOVERY_CODE_LEN};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Confirm {
	/// A code of the waiting secret.
	code: String,
}

#[derive(Serialize)]
struct Confirmed {
	totp: bool,
	/// Shown here and nowhere else.
	recovery_codes: Vec<String>,
}

const NOTHING_WAITS: &str =
	"No enrolment is waiting for a code. Start one with require_confirmation.";

/// Put the waiting secret of `name` in force, and answer its recovery codes.
pub async fn confirm(
	State(state): State<ApiState>,
	Extension(client_ip): Extension<ClientIp>,
	Extension(auth): Extension<MatchedAuth>,
	Path(name): Path<String>,
	body: Bytes,
) -> Result<Response, ApiError> {
	// Taken before the decision, so that the write is made on the account it
	// was made about.
	let holder = state.store().holder_of(&name);
	admit(&state, &auth, &name)?;
	let request: Confirm = serde_json::from_slice(&body)
		.map_err(|_| ApiError::invalid_input("the body is a JSON object with the string code"))?;
	// Refused before the store is read: no code this server issues is longer
	// than a recovery code.
	if request.code.len() > RECOVERY_CODE_LEN {
		return Err(ApiError::invalid_input(
			"the code is longer than any this server issues",
		));
	}
	let holder = holder.ok_or_else(no_account)?;
	let carried = Carried::capture();
	let recovery_codes = state
		.gated_blocking(move |state| {
			let codes = activate(state, &auth, &holder, &name, &request.code)?;
			carried.run(|| {
				audit::log_privilege_change(AuditEvent::TotpEnrolled, &name, client_ip.0);
			});
			Ok::<_, ApiError>(codes)
		})
		.await??;
	Ok((
		[(CACHE_CONTROL, "no-store")],
		Json(Confirmed {
			totp: true,
			recovery_codes,
		}),
	)
		.into_response())
}

/// Check `code` against the secret waiting for `name` and activate it. The
/// recovery codes of the account, when this call is the one that enrolled it.
fn activate(
	state: &ApiState,
	auth: &MatchedAuth,
	holder: &Holder,
	name: &str,
	code: &str,
) -> Result<Vec<String>, ApiError> {
	// The accounts stay held while the waiting secret is read and a wrong code
	// is counted: the name cannot change hands in between.
	let (waiting, step) = {
		let held = state.store().hold_accounts_bounded().map_err(not_written)?;
		let account = reached(state, auth, holder, &held, name)?;
		let waiting = state
			.store()
			.pending_totp(name)
			.map_err(not_written)?
			.ok_or_else(|| ApiError::conflict(NOTHING_WAITS))?;
		let now = crate::limits::epoch_now();
		let Some(step) = crate::totp::accepted_step(&waiting.secret, code, now) else {
			// A wrong code spends the same allowance as a failed sign-in.
			state.count_failed_code(auth.client_ip);
			state
				.store()
				.miss_pending_totp(name, &waiting.stored)
				.map_err(not_written)?;
			return Err(ApiError::forbidden("The code is not right."));
		};
		if account.credential_marker() != waiting.marker {
			return Err(ApiError::conflict(
				"The credentials of the account changed since the enrolment started. Start again.",
			));
		}
		(waiting, step)
	};
	let issued =
		crate::directory_store::issue_recovery_codes().map_err(|_| ApiError::internal())?;
	// Of two confirmations at once one gets the secret.
	state
		.store()
		.confirm_totp_if(name, &waiting, step, issued, |account| {
			holder.is(account)
				&& account.credential_marker() == waiting.marker
				&& still_admits(state, auth, account)
		})
		.map_err(not_written)?
		.map(super::codes)
		.ok_or_else(|| ApiError::conflict(NOTHING_WAITS))
}
