//! POST `/api/v1/accounts/{name}/totp`.

use axum::Extension;
use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::header::CACHE_CONTROL;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};

use super::{admit, no_account, not_written, still_admits};
use crate::api::audit::{self, AuditEvent, Carried};
use crate::api::error::ApiError;
use crate::api::state::{ApiState, ClientIp, MatchedAuth};
use crate::directory_store::DynamicAccount;

/// The body of the request, which may be absent.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Enrol {
	/// Keep the secret waiting until a code of it confirms it.
	#[serde(default)]
	require_confirmation: bool,
}

/// The new secret and its `otpauth://` provisioning URI.
#[derive(Serialize)]
struct Enrolled {
	secret: String,
	otpauth_uri: String,
}

/// Generate a fresh TOTP secret. It is in force at once, or, with
/// `require_confirmation`, once [`super::confirm`] is given a code of it.
pub async fn enroll(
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
	let request: Enrol = if body.is_empty() {
		Enrol::default()
	} else {
		serde_json::from_slice(&body).map_err(|_| {
			ApiError::invalid_input(
				"the body is a JSON object with a boolean require_confirmation, or nothing",
			)
		})?
	};
	let secret = crate::totp::new_secret().ok_or_else(ApiError::internal)?;
	let holder = holder.ok_or_else(no_account)?;
	let carried = Carried::capture();
	let (account, waiting) = (name.clone(), secret.clone());
	state
		.gated_blocking(move |state| {
			let authorize = |current: &DynamicAccount| {
				holder.is(current) && still_admits(state, &auth, current)
			};
			if request.require_confirmation {
				state
					.store()
					.begin_totp_if(&account, &waiting, authorize)
					.map_err(not_written)
			} else {
				state
					.store()
					.set_totp_if(&account, Some(waiting), authorize)
					.map_err(not_written)?;
				carried.run(|| {
					audit::log_privilege_change(AuditEvent::TotpEnrolled, &account, client_ip.0);
				});
				Ok(())
			}
		})
		.await??;
	let hosted = state.domains();
	let issuer = hosted.first().map(String::as_str).unwrap_or("mail");
	let otpauth_uri = crate::totp::provisioning_uri(issuer, &name, &secret);
	Ok((
		[(CACHE_CONTROL, "no-store")],
		Json(Enrolled {
			secret,
			otpauth_uri,
		}),
	)
		.into_response())
}
