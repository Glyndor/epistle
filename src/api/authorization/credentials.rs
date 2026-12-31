//! Who changes the credentials of an account: its password and its second
//! factor. `manage:write` does, as it does every other write; the
//! `credentials` scope does only this, and never to an administrator account.

use super::Principal;
use crate::api::api_keys::Scope;
use crate::api::error::ApiError;
use crate::api::state::{ApiState, MatchedAuth};

impl Principal {
	/// Whether the credential may change the credentials of the account
	/// `name`. An account named in `[api] admins` takes this only from an
	/// unrestricted key that holds `manage:write`.
	pub(crate) fn admits_credential_change(&self, state: &ApiState, name: &str) -> bool {
		if self.admits_scope(Scope::ManageWrite) {
			self.is_unrestricted() || !state.is_protected_admin(name)
		} else {
			self.admits_scope(Scope::Credentials) && !state.is_protected_admin(name)
		}
	}

	/// The refusal of a change to the credentials of an administrator account.
	/// Asked after the scope check, so a key that cannot see the account still
	/// gets the `404`.
	pub(in crate::api) fn require_credential_change(
		&self,
		state: &ApiState,
		name: &str,
	) -> Result<(), ApiError> {
		if self.admits_credential_change(state, name) {
			Ok(())
		} else {
			Err(ApiError::forbidden(
				"an administrator account is changed only by an unrestricted key.",
			))
		}
	}

	/// Whether the credential of `auth`, read now, may change the credentials
	/// of the account `name` with the addresses `addresses`.
	pub(in crate::api) fn still_changes_credentials(
		state: &ApiState,
		auth: &MatchedAuth,
		name: &str,
		addresses: &[String],
	) -> bool {
		let now = Principal::for_token(state, auth);
		now.admits_account(name, addresses) && now.admits_credential_change(state, name)
	}
}
