//! `/api/v1/accounts`: list, create, delete, change password.
//!
//! `DELETE /api/v1/accounts/{name}` requires the `?queue=` query
//! parameter (`discard` or `drain`) so a misconfigured client never
//! silently drops queued mail. The response carries the per-record
//! counts removed (mailbox, satellites, queue), and an audit event is
//! emitted on the `epistle::api::audit` target with the same counts
//! plus the resolved client IP.

use axum::Extension;
use axum::Json;
use axum::extract::{Path, Query, State};
use serde::{Deserialize, Serialize};

use crate::api::Principal;
use crate::api::api_keys::Scope;
use crate::api::audit::{self, AuditEvent};
use crate::api::authorization::suspension::{CREDENTIALS_OR_NAME, REMOVING};
use crate::api::error::ApiError;
use crate::api::state::{AccountView, ApiState, ClientIp, MatchedAuth};
use crate::directory_store::removal::{QueuePolicy, Removed};
use crate::directory_store::{DynamicAccount, StoreError};

#[cfg(test)]
mod tests;

/// One account of the listing.
#[derive(Serialize)]
struct Listed {
	#[serde(flatten)]
	account: AccountView,
	/// Whether the account is disabled: it cannot sign in.
	disabled: bool,
	/// When the password of an API-managed account was last set, in RFC 3339
	/// UTC; `null` for a password not changed since the upgrade, and for an
	/// account declared in the configuration file, in SQL or in LDAP, which
	/// epistle does not keep.
	credentials_changed_at: Option<String>,
}

#[derive(Serialize)]
pub struct Accounts {
	accounts: Vec<Listed>,
}

pub async fn list(
	State(state): State<ApiState>,
	Extension(auth): Extension<MatchedAuth>,
) -> Json<Accounts> {
	let principal = Principal::for_token(&state, &auth);
	// One snapshot of the dynamic rows serves every dynamic account listed: the
	// view and the metadata of an account come from the same row.
	let rows = state.store().dynamic_accounts();
	crate::pause::at(
		"accounts_listing_snapshots",
		&state.data_dir().to_string_lossy(),
	);
	let configured = state
		.accounts()
		.into_iter()
		.filter(|account| !account.dynamic)
		.map(|account| (account, None));
	let dynamic = rows.iter().map(|row| {
		let account = AccountView {
			id: row.id,
			name: row.name.clone(),
			display_name: row.display_name.clone(),
			addresses: row.addresses.clone(),
			dynamic: true,
		};
		(account, Some(row))
	});
	let accounts = configured
		.chain(dynamic)
		.filter(|(account, _)| principal.admits_account(&account.name, &account.addresses))
		.map(|(account, row)| Listed {
			account,
			disabled: row.is_some_and(|row| row.disabled),
			credentials_changed_at: row
				.and_then(|row| row.password_changed_at)
				.map(crate::clock::rfc3339),
		})
		.collect();
	Json(Accounts { accounts })
}

/// Reject a mutation aimed at an account outside the caller's domains.
///
/// The answer is `404`, not `403`: a key confined to one tenant must not be
/// able to enumerate another tenant's account names by reading the status
/// code, so an account it may not touch answers exactly as one that does not
/// exist, before the route looks at anything else in the request.
pub(super) fn require_in_scope(
	state: &ApiState,
	principal: &Principal,
	name: &str,
) -> Result<(), ApiError> {
	super::scope::account_in_scope(state, principal, name)
}

/// An account named in `[api] admins` administers the whole server, so only an
/// unrestricted key may create it, delete it, or change its addresses or the
/// credentials it signs in with.
pub(super) fn admits_admin_write(state: &ApiState, principal: &Principal, name: &str) -> bool {
	principal.is_unrestricted() || !state.is_protected_admin(name)
}

/// Asked after the scope check, so a key that cannot see the account still
/// gets the `404`.
pub(super) fn require_admin_write(
	state: &ApiState,
	principal: &Principal,
	name: &str,
) -> Result<(), ApiError> {
	if admits_admin_write(state, principal, name) {
		Ok(())
	} else {
		Err(ApiError::forbidden(
			"an administrator account is changed only by an unrestricted key.",
		))
	}
}

#[derive(Deserialize)]
pub struct CreateAccount {
	name: String,
	addresses: Vec<String>,
	password: String,
	#[serde(default)]
	display_name: Option<String>,
}

#[derive(Serialize)]
pub struct Created {
	created: String,
}

/// Enforce the global password policy (length, printable-ASCII character set,
/// and rejection of known-breached passwords) via the shared `password` module,
/// mapping any rejection to a `400` with a non-revealing message.
fn check_password(password: &str) -> Result<(), ApiError> {
	crate::password::validate(password)
		.map_err(|rejection| ApiError::invalid_input(rejection.message()))
}

pub async fn create(
	State(state): State<ApiState>,
	Extension(client_ip): Extension<ClientIp>,
	Extension(auth): Extension<MatchedAuth>,
	Json(request): Json<CreateAccount>,
) -> Result<Json<Created>, ApiError> {
	// Checked before the password, so a caller cannot use the password
	// rejection to probe which addresses another tenant already has.
	let principal = Principal::for_token(&state, &auth);
	if !principal.admits_addresses(&request.addresses) {
		return Err(ApiError::invalid_input(
			"address outside the domains this key may act on",
		));
	}
	super::scope::name_available(
		&state,
		&principal,
		&crate::directory_store::account_name(&request.name),
	)?;
	// The same answer as a name held outside the key's reach, so the list of
	// administrators is not told apart from the other names.
	if !admits_admin_write(
		&state,
		&principal,
		&crate::directory_store::account_name(&request.name),
	) {
		return Err(ApiError::invalid_input(super::scope::UNAVAILABLE));
	}
	// Per-tenant `max_accounts`: a cap waiting will not lift is a `409`, not
	// a `429` (`ApiError::conflict` exists exactly for this). Checked before
	// the password for the same reason as the scope check above.
	if let Err(message) = state
		.tenant_limits()
		.check_account_creation(state.store(), &request.addresses)
	{
		return Err(ApiError::conflict(message));
	}
	check_password(&request.password)?;
	let prepared = state
		.store()
		.password_policy()
		.prepare(&request.password)
		.map_err(|rejection| ApiError::invalid_input(rejection.message()))?
		.into_secret();
	let scram = state.store().scram_enabled();
	let (password_hash, scram) = state.derive_password(prepared, scram).await?;
	let name = crate::directory_store::account_name(&request.name);
	let addresses = request.addresses.clone();
	let account = DynamicAccount {
		name: name.clone(),
		addresses: request.addresses,
		password_hash,
		scram,
		totp_secret: None,
		disabled: false,
		quota_bytes: None,
		allowed_protocols: None,
		display_name: request.display_name,
		..DynamicAccount::default()
	};
	// The key is asked again at the write: it was last asked before the
	// password was derived.
	state
		.store()
		.add_if_with_name_conflict(
			account,
			|| {
				Principal::still_reaches_addresses(&state, &auth, Scope::ManageWrite, &addresses)
					&& admits_admin_write(&state, &Principal::for_token(&state, &auth), &name)
			},
			// Decided on the account that holds the name under the store's
			// lock: one outside the key's reach is not named.
			|known, held| {
				if !principal.is_unrestricted() && !principal.admits_account(known, held) {
					StoreError::Invalid(super::scope::UNAVAILABLE.to_string())
				} else {
					StoreError::Duplicate(name.clone())
				}
			},
		)
		.map_err(store_error)?;
	// The password the account is born with is a credential change, so it
	// leaves the same line a later password change does.
	audit::log_privilege_change(AuditEvent::AccountCreated, &name, client_ip.0);
	audit::log_privilege_change(AuditEvent::PasswordReset, &name, client_ip.0);
	Ok(Json(Created { created: name }))
}

#[derive(Serialize)]
pub struct RemovedResponse {
	removed: String,
	#[serde(flatten)]
	counts: Removed,
}

/// Query parameters for `DELETE /api/v1/accounts/{name}`. `queue` is
/// required: omitting it (or sending an unknown value) returns `400
/// invalid_input` listing the two accepted values, so a misconfigured
/// client never accidentally drops queued mail.
#[derive(Deserialize)]
pub struct RemoveQuery {
	#[serde(default)]
	queue: Option<String>,
}

/// Parse the `?queue=` query parameter into the typed policy. The API
/// has no default: `queue=discard|drain` must be present.
fn parse_queue_policy(value: Option<&str>) -> Result<QueuePolicy, ApiError> {
	match value {
		Some("discard") => Ok(QueuePolicy::Discard),
		Some("drain") => Ok(QueuePolicy::Drain),
		_ => Err(ApiError::invalid_input(
			"queue parameter must be one of: discard, drain",
		)),
	}
}

pub async fn remove(
	State(state): State<ApiState>,
	Extension(client_ip): Extension<ClientIp>,
	Extension(auth): Extension<MatchedAuth>,
	Path(name): Path<String>,
	Query(query): Query<RemoveQuery>,
) -> Result<Json<RemovedResponse>, ApiError> {
	let principal = Principal::for_token(&state, &auth);
	require_in_scope(&state, &principal, &name)?;
	let queue = parse_queue_policy(query.queue.as_deref())?;
	require_admin_write(&state, &principal, &name)?;
	// Removing a suspended account would be a way round the suspension, and
	// then its name and addresses are free to be taken again.
	if !principal.admits_suspended(state.store().is_disabled(&name)) {
		return Err(ApiError::forbidden(REMOVING));
	}
	// The removal runs on a task of its own: a client that goes away must not
	// leave the account half removed and unrecorded. The task reads the key
	// again at the write that reserves the account, before anything of it is
	// destroyed.
	let removal_state = state.clone();
	let counts = crate::api::account_removal::remove(
		&state,
		&name,
		queue,
		crate::api::account_removal::Via::Rest,
		client_ip.0,
		move |account| {
			let now = Principal::for_token(&removal_state, &auth);
			now.admits_scope(Scope::ManageWrite)
				&& now.admits_account(&account.name, &account.addresses)
				&& now.admits_suspended(account.disabled)
				&& admits_admin_write(&removal_state, &now, &account.name)
		},
	)
	.await
	.map_err(store_error)?;
	Ok(Json(RemovedResponse {
		removed: name,
		counts,
	}))
}

#[derive(Deserialize)]
pub struct SetPassword {
	password: String,
}

#[derive(Serialize)]
pub struct PasswordChanged {
	updated: String,
}

pub async fn set_password(
	State(state): State<ApiState>,
	Extension(client_ip): Extension<ClientIp>,
	Extension(auth): Extension<MatchedAuth>,
	Path(name): Path<String>,
	Json(request): Json<SetPassword>,
) -> Result<Json<PasswordChanged>, ApiError> {
	let principal = Principal::for_token(&state, &auth);
	require_in_scope(&state, &principal, &name)?;
	require_admin_write(&state, &principal, &name)?;
	// Refused before the derivations, for a key confined to domains and an
	// account the operator suspended.
	if !principal.admits_suspended(state.store().is_disabled(&name)) {
		return Err(ApiError::forbidden(CREDENTIALS_OR_NAME));
	}
	check_password(&request.password)?;
	// The policy's `prepare` canonicalises the candidate, and the hash and the
	// SCRAM derive are both made from those same bytes, so the stored argon2id
	// PHC and the verifier agree at verify-time regardless of which keyboard
	// the candidate came from.
	let prepared = state
		.store()
		.password_policy()
		.prepare(&request.password)
		.map_err(|rejection| ApiError::invalid_input(rejection.message()))?
		.into_secret();
	let scram_enabled = state.store().scram_enabled();
	let (hash, scram) = state.derive_password(prepared, scram_enabled).await?;
	// The reach was checked before the key derivations; the key is read again
	// and asked about the account as it is when the password is written.
	state
		.store()
		.set_password_hash_if(&name, hash, scram, |account| {
			Principal::still_reaches_account(
				&state,
				&auth,
				Scope::ManageWrite,
				&account.name,
				&account.addresses,
			) && admits_admin_write(&state, &Principal::for_token(&state, &auth), &account.name)
				&& Principal::for_token(&state, &auth).admits_suspended(account.disabled)
		})
		.map_err(store_error)?;
	audit::log_privilege_change(AuditEvent::PasswordReset, &name, client_ip.0);
	Ok(Json(PasswordChanged { updated: name }))
}

/// The enrolled TOTP secret and its `otpauth://` provisioning URI.
#[derive(Serialize)]
pub struct TotpEnrolled {
	secret: String,
	otpauth_uri: String,
}

/// POST `/accounts/{name}/totp`: generate and store a fresh TOTP secret (2FA).
pub async fn enroll_totp(
	State(state): State<ApiState>,
	Extension(client_ip): Extension<ClientIp>,
	Extension(auth): Extension<MatchedAuth>,
	Path(name): Path<String>,
) -> Result<Json<TotpEnrolled>, ApiError> {
	let principal = Principal::for_token(&state, &auth);
	require_in_scope(&state, &principal, &name)?;
	require_admin_write(&state, &principal, &name)?;
	// Refused before a secret is made or removed, for a key confined to
	// domains and an account the operator suspended.
	if !principal.admits_suspended(state.store().is_disabled(&name)) {
		return Err(ApiError::forbidden(CREDENTIALS_OR_NAME));
	}
	use ring::rand::SecureRandom;
	let mut bytes = [0u8; 20];
	ring::rand::SystemRandom::new()
		.fill(&mut bytes)
		.map_err(|_| ApiError::internal())?;
	let secret = crate::totp::encode_base32(&bytes);
	// The reach was checked before the secret was made; the key is read again
	// and asked about the account as it is when the secret is written.
	state
		.store()
		.set_totp_if(&name, Some(secret.clone()), |account| {
			let now = Principal::for_token(&state, &auth);
			now.admits_scope(Scope::ManageWrite)
				&& now.admits_account(&account.name, &account.addresses)
				&& admits_admin_write(&state, &now, &account.name)
				&& now.admits_suspended(account.disabled)
		})
		.map_err(store_error)?;
	let hosted = state.domains();
	let issuer = hosted.first().map(String::as_str).unwrap_or("mail");
	let otpauth_uri = format!("otpauth://totp/{issuer}:{name}?secret={secret}&issuer={issuer}");
	audit::log_privilege_change(AuditEvent::TotpEnrolled, &name, client_ip.0);
	Ok(Json(TotpEnrolled {
		secret,
		otpauth_uri,
	}))
}

/// DELETE `/accounts/{name}/totp`: disable two-factor auth for the account.
pub async fn disable_totp(
	State(state): State<ApiState>,
	Extension(client_ip): Extension<ClientIp>,
	Extension(auth): Extension<MatchedAuth>,
	Path(name): Path<String>,
) -> Result<Json<PasswordChanged>, ApiError> {
	let principal = Principal::for_token(&state, &auth);
	require_in_scope(&state, &principal, &name)?;
	require_admin_write(&state, &principal, &name)?;
	// Refused before a secret is made or removed, for a key confined to
	// domains and an account the operator suspended.
	if !principal.admits_suspended(state.store().is_disabled(&name)) {
		return Err(ApiError::forbidden(CREDENTIALS_OR_NAME));
	}
	state
		.store()
		.set_totp_if(&name, None, |account| {
			let now = Principal::for_token(&state, &auth);
			now.admits_scope(Scope::ManageWrite)
				&& now.admits_account(&account.name, &account.addresses)
				&& admits_admin_write(&state, &now, &account.name)
				&& now.admits_suspended(account.disabled)
		})
		.map_err(store_error)?;
	audit::log_privilege_change(AuditEvent::TotpDisabled, &name, client_ip.0);
	Ok(Json(PasswordChanged { updated: name }))
}

pub(super) fn store_error(error: StoreError) -> ApiError {
	match error {
		StoreError::Invalid(message) => ApiError::invalid_input(&message),
		StoreError::Duplicate(what) => ApiError::invalid_input(&format!("{what} already exists.")),
		StoreError::NotFound(_) => ApiError::not_found("no such dynamic account"),
		StoreError::Capped(reached) => ApiError::limit_reached(&reached),
		// The tenant's cap on accounts: the same `409` the early check
		// answers, so a request refused by either one looks alike.
		StoreError::TenantCapped(message) => ApiError::conflict(message),
		StoreError::LimitReached { .. } => ApiError::internal(),
		StoreError::Io(_) => ApiError::internal(),
		StoreError::BayesPurge { .. } => ApiError::internal(),
		StoreError::BeingRemoved(name) => {
			ApiError::conflict(format!("account {name} is being removed"))
		}
	}
}
