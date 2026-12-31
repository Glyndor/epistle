//! `/api/v1/accounts/{name}/totp`: enrol a second factor, confirm it with its
//! first code, and make a new set of recovery codes.

mod confirm;
mod enroll;
mod recovery_codes;
#[cfg(test)]
mod tests;

pub use confirm::confirm;
pub use enroll::enroll;
pub use recovery_codes::recovery_codes;

/// The largest body these routes read.
pub(super) const MAX_BODY: usize = 4096;

use super::accounts::{admits_admin_write, require_admin_write, require_in_scope};
use crate::api::Principal;
use crate::api::api_keys::Scope;
use crate::api::authorization::suspension::CREDENTIALS_OR_NAME;
use crate::api::error::ApiError;
use crate::api::state::{ApiState, MatchedAuth};
use crate::directory_store::{DynamicAccount, HeldAccounts, Holder, NewCodes, StoreError};

/// Whether the caller may write the second factor of `name`, asked before
/// anything is made or removed.
fn admit(state: &ApiState, auth: &MatchedAuth, name: &str) -> Result<(), ApiError> {
	let principal = Principal::for_token(state, auth);
	require_in_scope(state, &principal, name)?;
	require_admin_write(state, &principal, name)?;
	// A key confined to domains does not touch an account the operator
	// suspended.
	if !principal.admits_suspended(state.store().is_disabled(name)) {
		return Err(ApiError::forbidden(CREDENTIALS_OR_NAME));
	}
	Ok(())
}

/// [`admit`] asked again, with the key as it is now, about the account as it is
/// when the write is made.
fn still_admits(state: &ApiState, auth: &MatchedAuth, account: &DynamicAccount) -> bool {
	let now = Principal::for_token(state, auth);
	now.admits_scope(Scope::ManageWrite)
		&& now.admits_account(&account.name, &account.addresses)
		&& admits_admin_write(state, &now, &account.name)
		&& now.admits_suspended(account.disabled)
}

/// The account `holder` was taken from, as the held accounts have it now, when
/// the caller still reaches it.
fn reached<'a>(
	state: &ApiState,
	auth: &MatchedAuth,
	holder: &Holder,
	held: &'a HeldAccounts<'_>,
	name: &str,
) -> Result<&'a DynamicAccount, ApiError> {
	held.row(name)
		.filter(|account| {
			!held.removal_pending(name) && holder.is(account) && still_admits(state, auth, account)
		})
		.ok_or_else(no_account)
}

fn no_account() -> ApiError {
	ApiError::not_found("no such dynamic account")
}

/// The codes of a set just written. One in force that could not be made durable
/// is logged and answered: refusing would lose codes that already work.
fn codes(written: NewCodes) -> Vec<String> {
	if let Some(error) = &written.unsynced {
		tracing::warn!(
			target: "epistle::auth",
			event = "totp.records.not_durable",
			error = %error,
			"the recovery codes are in force, but the records may not survive a power failure"
		);
	}
	written.codes
}

/// The answer to a read or a write of the second factor that was not made.
fn not_written(error: StoreError) -> ApiError {
	match error {
		StoreError::Io(error) if error.kind() == std::io::ErrorKind::TimedOut => {
			ApiError::unavailable("The second-factor store is busy. Try again shortly.")
		}
		other => super::accounts::store_error(other),
	}
}
