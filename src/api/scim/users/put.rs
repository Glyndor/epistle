//! `PUT /Users/{id}`: replace what SCIM models of an account.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::{Extension, Json};

use crate::api::Principal;
use crate::api::api_keys::Scope;
use crate::api::authorization::suspension::{CREDENTIALS_OR_NAME, undone_by_replacement};
use crate::api::scim::error::ScimError;
use crate::api::scim::types::User;
use crate::api::state::{ApiState, ClientIp, MatchedAuth};
use crate::directory_store::{DynamicAccount, NewPassword};

use super::audit::Changes;
use super::{
	answer_in_scope, check_password, derive_scram, hash_password, is_the_same_account,
	lookup_in_scope, path_target, render_user, require_addresses_in_scope, resolve_addresses,
	scim_resource, store_to_scim,
};

/// `PUT /Users/{id}` — replace the account. We refuse to change `userName`
/// (renames are not supported; see the module doc). Otherwise we honour
/// `active`, `emails`, and the optional `password` extension. Returns 200
/// with the rendered resource.
pub async fn put_user(
	State(state): State<ApiState>,
	Extension(auth): Extension<MatchedAuth>,
	Extension(client_ip): Extension<ClientIp>,
	Path(id): Path<String>,
	Json(body): Json<User>,
) -> Result<impl IntoResponse, ScimError> {
	let principal = Principal::for_token(&state, &auth);
	let target = path_target(&state, &id)?;
	let existing = lookup_in_scope(&state, &principal, &target)?;
	// From here `id` is the account name, whichever of the two the path held.
	let id = existing.name.clone();
	if crate::directory_store::account_name(&body.user_name) != id {
		return Err(ScimError::invalid(
			"userName cannot be changed via PUT; use DELETE then POST",
		));
	}

	// The name the account would hold, in the canonical form the store keeps:
	// every comparison below is made on it, so a request that repeats the
	// stored name with a space around it is not a rename.
	let display_name = match body.display_name.as_deref() {
		Some(raw) => {
			crate::directory_store::display_name::validate_new(raw).map_err(ScimError::invalid)?
		}
		None => None,
	};
	// The new addresses are checked before anything is written, so a refused
	// replace leaves the password as it was.
	let addresses = resolve_addresses(&body.emails, &existing.addresses)?;
	require_addresses_in_scope(&principal, &addresses)?;
	let disabled = !body.active;
	if let Some(refusal) = undone_by_replacement(disabled, &existing.addresses, &addresses)
		&& !principal.admits_suspended(existing.disabled)
	{
		return Err(ScimError::forbidden(refusal));
	}
	// A password or a display name that would change is refused for a
	// suspended account by a key that is confined.
	let renames = display_name != existing.display_name;
	if (body.password.is_some() || renames) && !principal.admits_suspended(existing.disabled) {
		return Err(ScimError::forbidden(CREDENTIALS_OR_NAME));
	}
	state
		.tenant_limits()
		.check_account_move(state.store(), &existing.addresses, &addresses)
		.map_err(ScimError::conflict)?;
	let new_password = match body.password.as_deref() {
		Some(plain) => {
			check_password(plain)?;
			Some(NewPassword {
				hash: hash_password(plain, state.store())?,
				scram: derive_scram(plain, state.store())?,
			})
		}
		None => None,
	};
	// The replacement is made under the store's lock, from the account as it
	// is then. What SCIM does not model (quota, forwards, catch-all, the
	// `Sent` copy, the send and receive switches, the allowed protocols) stays
	// as it is, and so do the addresses when the request names none. The key
	// is read again there too, and asked about the account as it is and as it
	// would become, and about the suspension it would undo. An administrator's
	// account is changed only by a key that is still unrestricted. It is asked,
	// first, whether that account is the one this request read: a name that
	// went to another account while the password was hashed is not replaced.
	let password_sent = new_password.is_some();
	let previous = state
		.store()
		.replace_account_if(&id, new_password, |current| {
			if !is_the_same_account(&target, &existing, current) {
				return None;
			}
			let addresses = if body.emails.is_empty() {
				current.addresses.clone()
			} else {
				addresses
			};
			let now = Principal::for_token(&state, &auth);
			let reaches = |addresses: &[String]| now.admits_account(&current.name, addresses);
			let may_leave_it_so = undone_by_replacement(disabled, &current.addresses, &addresses)
				.is_none()
				|| now.admits_suspended(current.disabled);
			let may_keep_credentials = (body.password.is_none()
				&& display_name == current.display_name)
				|| now.admits_suspended(current.disabled);
			(now.admits_scope(Scope::Scim)
				&& reaches(&current.addresses)
				&& reaches(&addresses)
				&& may_leave_it_so
				&& may_keep_credentials
				&& (now.is_unrestricted() || !state.is_protected_admin(&current.name)))
			.then(|| DynamicAccount {
				addresses,
				disabled,
				display_name: display_name.clone(),
				..current.clone()
			})
		})
		.map_err(store_to_scim)?;
	// The account is written: the line of every change it made follows, on
	// this task and before anything else can be awaited. The password is a
	// change whenever it is sent: the stored verifier, its salt and the SCRAM
	// credentials are replaced, and the account's outstanding credentials are
	// reset. The state is a change only when the write found another one.
	let mut changes = Changes::new(&id, principal.key_label(), client_ip.0);
	if password_sent {
		changes.password();
	}
	changes.state(previous.disabled, disabled);
	changes.write();
	let stored = answer_in_scope(&state, &auth, &target)?;
	Ok(scim_resource(StatusCode::OK, render_user(&stored)))
}
