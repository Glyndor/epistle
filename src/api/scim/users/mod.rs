//! SCIM `/Users` endpoints: list, create, read, replace, patch, delete.
//!
//! All write paths land on the same `AccountStore` the management API uses
//! (`POST /api/v1/accounts`, `DELETE /api/v1/accounts/{name}`), so SCIM and
//! the operator-facing CLI see one consistent account model.
//!
//! `id` is the account's identifier (its `AccountId`, a UUID), or the login name
//! for an account that holds none. SCIM treats it as opaque and stable, and
//! unlike the name the identifier is not handed out again when an account is
//! deleted and made again under the same name. `userName` is the login name.
//! Every route that takes an `{id}` also takes the login name, so an identity
//! provider that stored the name keeps working; it learns the identifier from
//! the next response. A text that is the identifier of one account and the
//! name of another answers `409`, and an `{id}` that no account holds, or that
//! the key may not reach, answers the same `404` whatever the reason. A write
//! aimed at an identifier is made only on the account that still holds it,
//! decided under the store's lock: an account deleted and made again under the
//! same name has another identifier and is left alone. We do not honour
//! `userName` changes (`PUT` and `PATCH` both reject them): the account name
//! is the directory's primary key, and renaming a primary key would orphan
//! every dependent record (mailbox, quota, scram credentials).
//!
//! A credential change leaves the same trace as the management route that
//! makes it: a password SCIM sets writes `account.password_reset` and an
//! account it suspends or enables again writes `account.disabled` or
//! `account.enabled` (see [`audit`]). A request that changed nothing writes
//! no line, and neither the password nor its hash is ever written.
//!
//! `PUT` and `PATCH` read the account once to refuse early what the key may
//! not do. What a write keeps, and whether it changed the state of the
//! account, comes from the account the write found under the store's lock.
//!
//! A suspended account is not resumed, removed or readdressed by a key
//! confined to domains, as [`crate::api::authorization::suspension`] says. The
//! write asks that again, of the account and the key as they are then.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::{Extension, Json};
use serde::Deserialize;

use super::error::{CONTENT_TYPE, ScimError};
use super::types::{Email, ListResponse, Name, USER_SCHEMA, User};
use crate::api::Principal;
use crate::api::api_keys::Scope;
use crate::api::authorization::suspension::REMOVING;
use crate::api::state::{ApiState, ClientIp, MatchedAuth};
use crate::directory_store::removal::QueuePolicy;
use crate::directory_store::{DynamicAccount, StoreError, WireRefusal, WireTarget, same_holder};

mod audit;
mod patch;
mod put;
use audit::Changes;
pub use patch::patch_user;
pub use put::put_user;

/// Build a SCIM `User` JSON from a `DynamicAccount` (RFC 7643 §4.1). The
/// `id` is the account identifier, or the name while it has none; `userName`
/// is the name. `active` mirrors `disabled`; `emails` carries
/// every address the account owns. `password` is intentionally never
/// rendered (RFC 7643 §8.2 marks it write-only).
fn render_user(account: &DynamicAccount) -> User {
	let emails: Vec<Email> = account
		.addresses
		.iter()
		.enumerate()
		.map(|(index, value)| Email {
			value: value.clone(),
			r#type: Some(if index == 0 {
				"work".to_string()
			} else {
				"other".to_string()
			}),
			primary: Some(index == 0),
		})
		.collect();
	User {
		id: Some(crate::directory_store::wire_id(&account.name, account.id)),
		schemas: vec![USER_SCHEMA.to_string()],
		external_id: None,
		user_name: account.name.clone(),
		display_name: account.display_name.clone(),
		active: !account.disabled,
		emails,
		name: Some(Name::default()),
		password: None,
	}
}

/// Wrap a serialisable resource into the SCIM `Content-Type` envelope.
fn scim_resource<T: serde::Serialize>(status: StatusCode, value: T) -> impl IntoResponse {
	let body = serde_json::to_value(value).expect("encode SCIM resource");
	(
		status,
		[(axum::http::header::CONTENT_TYPE, CONTENT_TYPE)],
		Json(body),
	)
}

/// The account an `{id}` of a route stands for: the identifier of an account,
/// or a name. An identifier no account holds answers `404`, like an unknown
/// name does at the lookup that follows, and a text that is the identifier of
/// one account and the name of another answers `409`: it cannot be told which
/// one the client means, and neither is acted on.
fn path_target(state: &ApiState, id: &str) -> Result<WireTarget, ScimError> {
	state
		.store()
		.resolve_wire(id)
		.map_err(|refusal| match refusal {
			WireRefusal::Unknown => no_such_user(),
			WireRefusal::Ambiguous => ScimError::conflict(
				"the id is the identifier of one user and the userName of another",
			),
		})
}

/// The `404` of a user that does not exist or that the key may not see. It
/// names nothing: not the name the request resolved to, nor the text it sent.
fn no_such_user() -> ScimError {
	ScimError::not_found("no such user")
}

/// Look up a dynamic account by name. `NotFound` becomes a SCIM 404; any
/// other store error becomes a 500 with no leaked detail.
fn lookup(state: &ApiState, name: &str) -> Result<DynamicAccount, ScimError> {
	state.store().dynamic(name).ok_or_else(no_such_user)
}

/// Look up the dynamic account `target` names that the calling key may see. A key confined to some domains (`--domain` on `api-key add`)
/// provisions the accounts that sit entirely inside them and nobody else's.
/// An account outside the scope is reported exactly like one that does not
/// exist, and so is one that no longer holds the identifier the request asked
/// by (its name went to another account), so the key cannot learn another
/// tenant's account names from the status code or the body.
fn lookup_visible(
	state: &ApiState,
	principal: &Principal,
	target: &WireTarget,
) -> Result<DynamicAccount, ScimError> {
	let account = lookup(state, target.name())?;
	let asked_for_it = target.id().is_none_or(|id| account.id == Some(id));
	if asked_for_it && principal.admits_account(&account.name, &account.addresses) {
		Ok(account)
	} else {
		Err(no_such_user())
	}
}

/// The account a write is aimed at: one the key sees, and not an
/// administrator's (`[api] admins`) unless the key is unrestricted.
fn lookup_in_scope(
	state: &ApiState,
	principal: &Principal,
	target: &WireTarget,
) -> Result<DynamicAccount, ScimError> {
	let account = lookup_visible(state, principal, target)?;
	if !principal.is_unrestricted() && state.is_protected_admin(&account.name) {
		return Err(ScimError::forbidden(
			"an administrator account is changed only by an unrestricted key",
		));
	}
	Ok(account)
}

/// The account a write answers with, read again as the caller holds it at the
/// answer: another administrator may have moved it out of the caller's domains
/// between the commit and this read. Outside the caller's reach, or once the
/// caller no longer holds the SCIM scope, it is answered as an account that
/// does not exist.
pub(super) fn answer_in_scope(
	state: &ApiState,
	auth: &MatchedAuth,
	target: &WireTarget,
) -> Result<DynamicAccount, ScimError> {
	let now = Principal::for_token(state, auth);
	if !now.admits_scope(Scope::Scim) {
		return Err(no_such_user());
	}
	lookup_in_scope(state, &now, target)
}

/// Whether `current`, the account the store holds under the lock, is the one
/// the request read as `existing`: the one that holds the identifier the
/// request asked by, or, for a request by name, one that does not hold another
/// identifier than the account first read.
fn is_the_same_account(
	target: &WireTarget,
	existing: &DynamicAccount,
	current: &DynamicAccount,
) -> bool {
	match target.id() {
		Some(id) => current.id == Some(id),
		None => same_holder(existing.id, current.id),
	}
}

/// Refuse addresses the calling key may not give out: a confined key cannot
/// create or move an account into a domain it was not given.
fn require_addresses_in_scope(
	principal: &Principal,
	addresses: &[String],
) -> Result<(), ScimError> {
	if principal.admits_addresses(addresses) {
		Ok(())
	} else {
		Err(ScimError::invalid(
			"address outside the domains this key may act on",
		))
	}
}

/// For a confined key, a `userName` that cannot be used answers one way
/// whether it is malformed or already held by an account outside the key's
/// domains. Account names are one namespace for the whole server, so without
/// this the "already exists" answer would let a tenant probe which names
/// the others use. A name held inside the scope still answers `409`, which the
/// key may know. An unconfined key keeps the precise errors.
fn require_name_available(
	state: &ApiState,
	principal: &Principal,
	name: &str,
) -> Result<(), ScimError> {
	if principal.is_unrestricted() {
		return Ok(());
	}
	let held_outside = state.name_held_outside(principal, name);
	// An administrator's name is answered like one held elsewhere.
	if held_outside
		|| state.is_protected_admin(name)
		|| crate::directory_store::validate_new_name(name).is_err()
	{
		return Err(ScimError::invalid("userName is not available"));
	}
	Ok(())
}

/// Map `StoreError` from a write path into the right SCIM error. `409` for
/// duplicates (the SCIM spec's "userName exists already" case), `404` for
/// unknown targets, `400` for invalid input, `500` for everything else.
fn store_to_scim(error: StoreError) -> ScimError {
	match error {
		StoreError::Duplicate(what) => ScimError::conflict(format!("\"{what}\" already exists")),
		StoreError::NotFound(_) => no_such_user(),
		StoreError::Invalid(what) => ScimError::invalid(what),
		// A cap that waiting will not lift: the same 409 a duplicate gets.
		StoreError::Capped(reached) => ScimError::conflict(reached.to_string()),
		// The tenant's cap on accounts: the same 409 the early check answers.
		StoreError::TenantCapped(message) => ScimError::conflict(message),
		StoreError::LimitReached { .. } => ScimError::internal(),
		StoreError::Io(_) => ScimError::internal(),
		StoreError::BayesPurge { .. } => ScimError::internal(),
		StoreError::BeingRemoved(name) => {
			ScimError::conflict(format!("user \"{name}\" is being removed"))
		}
	}
}

/// Enforce the global password policy via the shared `password` module,
/// mapping any rejection to a SCIM 400 with a non-revealing message.
fn check_password(password: &str) -> Result<(), ScimError> {
	crate::password::validate(password).map_err(|rejection| ScimError::invalid(rejection.message()))
}

/// Derive SCRAM-SHA-256 credentials from a plaintext password with a fresh
/// random salt. `None` when SCRAM is disabled via `[auth] scram = false`,
/// so a PUT that changes the password for an account that already has a
/// verifier drops the verifier. Fails closed if the CSPRNG cannot produce
/// a salt rather than storing a predictable one. The candidate is
/// NFKC-normalised under the store's password policy first, so a SCRAM
/// verifier derived here matches the proof a SCRAM-SHA-256 client sends
/// after its own SASLprep step (RFC 5802 / RFC 7677).
fn derive_scram(
	password: &str,
	store: &crate::directory_store::AccountStore,
) -> Result<Option<crate::smtp::scram::ScramStored>, ScimError> {
	if !store.scram_enabled() {
		return Ok(None);
	}
	let prepared = store
		.password_policy()
		.prepare(password)
		.map_err(|rejection| ScimError::invalid(rejection.message()))?;
	crate::smtp::scram::ScramStored::with_fresh_salt(prepared.as_ref())
		.map(Some)
		.ok_or_else(ScimError::internal)
}

/// Hash a plaintext password with the global argon2id KDF. The `password`
/// module has already vetted it; this just hashes the policy-prepared
/// bytes so the stored PHC matches what `verify_password` will see after
/// its own prepare step at login-time.
fn hash_password(
	password: &str,
	store: &crate::directory_store::AccountStore,
) -> Result<String, ScimError> {
	let prepared = store
		.password_policy()
		.prepare(password)
		.map_err(|rejection| ScimError::invalid(rejection.message()))?;
	crate::smtp::auth::hash_password(prepared.as_ref()).map_err(|_| ScimError::internal())
}

/// Resolve an account's full delivery list from the SCIM `emails` field.
/// Falls back to `fallback` if the IdP sent an empty list (the RFC permits
/// it; the directory requires at least one address, so we use the existing
/// set on PUT when the IdP omits `emails`).
fn resolve_addresses(emails: &[Email], fallback: &[String]) -> Result<Vec<String>, ScimError> {
	if emails.is_empty() {
		return Ok(fallback.to_vec());
	}
	let mut out: Vec<String> = Vec::with_capacity(emails.len());
	for email in emails {
		let lower = crate::util::address::normalize(&email.value);
		if lower.is_empty() {
			return Err(ScimError::invalid("email value must not be empty"));
		}
		if let Err(why) = crate::util::address_reason::parse(&lower) {
			return Err(ScimError::invalid(format!("email: {why}")));
		}
		out.push(lower);
	}
	Ok(out)
}

/// `GET /Users?filter=userName eq "x"&startIndex=1&count=50`.
#[derive(Debug, Deserialize)]
pub struct ListQuery {
	/// RFC 7644 §3.4.2.5 filter expression. We honour only
	/// `userName eq "x"` (case-sensitive value, single user). Anything
	/// else is rejected as 400 — silently ignoring unsupported filters
	/// would hide IdP misconfigurations.
	#[serde(default)]
	filter: Option<String>,
	/// 1-based index of the first result (default 1).
	#[serde(default, alias = "startIndex")]
	start_index: Option<u64>,
	/// Maximum number of results to return (default 100, capped at 200
	/// to match the ServiceProviderConfig declaration).
	#[serde(default)]
	count: Option<u64>,
}

/// Parse `userName eq "value"` exactly. SCIM strings are double-quoted
/// with backslash-escapes; we honour `\"` and `\\` and nothing else.
fn parse_user_name_eq(filter: &str) -> Result<String, ScimError> {
	let trimmed = filter.trim();
	let rest = trimmed.strip_prefix("userName").unwrap_or("").trim();
	let rest = rest
		.strip_prefix("eq")
		.ok_or_else(|| ScimError::invalid("only `userName eq \"x\"` is supported"))?
		.trim();
	let inner = rest
		.strip_prefix('"')
		.ok_or_else(|| ScimError::invalid("filter value must be a quoted string"))?
		.trim_end();
	let inner = inner
		.strip_suffix('"')
		.ok_or_else(|| ScimError::invalid("filter value must be a quoted string"))?;
	let mut out = String::with_capacity(inner.len());
	let mut chars = inner.chars();
	while let Some(c) = chars.next() {
		match c {
			'\\' => match chars.next() {
				Some('"') => out.push('"'),
				Some('\\') => out.push('\\'),
				Some(other) => {
					return Err(ScimError::invalid(format!(
						"unsupported filter escape \"\\{other}\""
					)));
				}
				None => return Err(ScimError::invalid("dangling filter escape")),
			},
			'"' => {
				return Err(ScimError::invalid(
					"a quote inside the filter value has to be escaped as \\\"",
				));
			}
			other => out.push(other),
		}
	}
	if out.is_empty() {
		return Err(ScimError::invalid("filter value must not be empty"));
	}
	Ok(out)
}

pub async fn list_users(
	State(state): State<ApiState>,
	Extension(auth): Extension<MatchedAuth>,
	Query(query): Query<ListQuery>,
) -> Result<impl IntoResponse, ScimError> {
	let start_index = query.start_index.unwrap_or(1).max(1);
	let count = query.count.unwrap_or(100).min(200);

	let principal = Principal::for_token(&state, &auth);
	let users: Vec<DynamicAccount> = state
		.store()
		.dynamic_accounts()
		.into_iter()
		.filter(|account| principal.admits_account(&account.name, &account.addresses))
		.collect();

	let matched: Vec<DynamicAccount> = if let Some(filter) = query.filter.as_deref() {
		let needle = parse_user_name_eq(filter)?;
		users
			.into_iter()
			.filter(|account| account.name == needle)
			.collect()
	} else {
		users
	};

	let total_results = matched.len() as u64;
	let offset = usize::try_from(start_index.saturating_sub(1)).unwrap_or(usize::MAX);
	let rendered: Vec<User> = matched
		.iter()
		.skip(offset)
		.take(count as usize)
		.map(render_user)
		.collect();
	let response = ListResponse::single_page(start_index, total_results, rendered);
	Ok(scim_resource(StatusCode::OK, response))
}

/// `POST /Users` — create the account. Returns 201 with the rendered
/// resource on success.
pub async fn create_user(
	State(state): State<ApiState>,
	Extension(auth): Extension<MatchedAuth>,
	Extension(client_ip): Extension<ClientIp>,
	Json(body): Json<User>,
) -> Result<impl IntoResponse, ScimError> {
	let name = crate::directory_store::account_name(&body.user_name);
	if name.is_empty() {
		return Err(ScimError::invalid("userName must not be empty"));
	}
	// The domains and the tenant's account cap are checked before the
	// password, so a caller cannot use the password rejection to probe which
	// addresses another tenant already has.
	let addresses = resolve_addresses(&body.emails, &[])?;
	let principal = Principal::for_token(&state, &auth);
	require_addresses_in_scope(&principal, &addresses)?;
	require_name_available(&state, &principal, &name)?;
	state
		.tenant_limits()
		.check_account_creation(state.store(), &addresses)
		.map_err(ScimError::conflict)?;

	let (password_hash, scram) = if let Some(plain) = body.password.as_deref() {
		check_password(plain)?;
		(
			hash_password(plain, state.store())?,
			derive_scram(plain, state.store())?,
		)
	} else {
		// No password supplied: create the account with an inert hash and
		// no SCRAM credentials. The IdP can PATCH `password` later, or the
		// operator can set one through the management API.
		(String::new(), None)
	};

	let active = body.active;
	let account = DynamicAccount {
		name: name.clone(),
		addresses,
		password_hash,
		scram,
		totp_secret: None,
		disabled: !active,
		quota_bytes: None,
		allowed_protocols: None,
		display_name: body.display_name.clone(),
		..DynamicAccount::default()
	};
	let addresses = account.addresses.clone();
	state
		.store()
		.add_if_with_name_conflict(
			account,
			|| {
				Principal::still_reaches_addresses(&state, &auth, Scope::Scim, &addresses)
					&& (!state.is_protected_admin(&name)
						|| Principal::still_unrestricted(&state, &auth, Scope::Scim))
			},
			// Decided on the account that holds the name under the store's
			// lock: one outside the key's reach is not named.
			|known, held| {
				if !principal.is_unrestricted() && !principal.admits_account(known, held) {
					StoreError::Invalid("userName is not available".to_string())
				} else {
					StoreError::Duplicate(name.clone())
				}
			},
		)
		.map_err(store_to_scim)?;
	// The account is on disk: the password it was born with and the state it
	// was born in are on the audit line, exactly as the management route
	// writes them.
	let mut changes = Changes::new(&name, principal.key_label(), client_ip.0);
	if body.password.is_some() {
		changes.password();
	}
	if !active {
		changes.active(false);
	}
	changes.write();
	let stored = answer_in_scope(&state, &auth, &WireTarget::Name(name.clone()))?;
	Ok(scim_resource(StatusCode::CREATED, render_user(&stored)))
}

/// `GET /Users/{id}`, where `id` is the account's identifier or its name.
pub async fn get_user(
	State(state): State<ApiState>,
	Extension(auth): Extension<MatchedAuth>,
	Path(id): Path<String>,
) -> Result<impl IntoResponse, ScimError> {
	let principal = Principal::for_token(&state, &auth);
	let target = path_target(&state, &id)?;
	let account = lookup_visible(&state, &principal, &target)?;
	Ok(scim_resource(StatusCode::OK, render_user(&account)))
}

/// `DELETE /Users/{id}` returns 204 with no body. Drains the account's
/// queued mail by default (SCIM has no place for an operator to choose
/// between discard and drain, and dropping mail silently is the worse
/// default). Emits the same `account.removed` audit event as the
/// management API so an IdP-driven deletion leaves the same trace as
/// an operator-initiated one.
pub async fn delete_user(
	State(state): State<ApiState>,
	Extension(auth): Extension<MatchedAuth>,
	Extension(client_ip): Extension<ClientIp>,
	Path(id): Path<String>,
) -> Result<impl IntoResponse, ScimError> {
	let principal = Principal::for_token(&state, &auth);
	let target = path_target(&state, &id)?;
	let account = lookup_in_scope(&state, &principal, &target)?;
	if !principal.admits_suspended(account.disabled) {
		return Err(ScimError::forbidden(REMOVING));
	}
	// The removal runs on a task of its own: a client that goes away must not
	// leave the account half removed and unrecorded. The task reads the key
	// again at the write that reserves the account, before anything of it is
	// destroyed, and asks too whether the account it finds under the lock is
	// the one this request read: a name that went to another account since
	// is not removed.
	let removal_state = state.clone();
	let name = account.name.clone();
	crate::api::account_removal::remove(
		&state,
		&name,
		QueuePolicy::Drain,
		crate::api::account_removal::Via::Scim,
		client_ip.0,
		move |current| {
			let now = Principal::for_token(&removal_state, &auth);
			is_the_same_account(&target, &account, current)
				&& now.admits_scope(Scope::Scim)
				&& now.admits_account(&current.name, &current.addresses)
				&& now.admits_suspended(current.disabled)
				&& (now.is_unrestricted() || !removal_state.is_protected_admin(&current.name))
		},
	)
	.await
	.map_err(store_to_scim)?;
	Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests;
