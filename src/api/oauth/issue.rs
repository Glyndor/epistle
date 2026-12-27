//! Answering a redeemed grant: the access token, and with refresh tokens
//! enabled the refresh token that goes with it, plus the
//! `grant_type=refresh_token` exchange itself.

use std::collections::HashMap;

use axum::Json;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};

use super::refresh::{
	self, FirstToken, Issued, MAX_REFRESH_TOKEN_CHARS, Outcome, SessionCap, Started,
};
use super::scopes::Scopes;
use super::{Authorized, AuthzServer, oauth_error};
use crate::api::ApiState;
use crate::config::SessionsWhenFull;

/// The success body of a token response (RFC 6749 section 5.1).
fn token_response(
	authz: &AuthzServer,
	access_token: &str,
	scopes: &Scopes,
	refresh_token: Option<&str>,
) -> Response {
	let mut body = serde_json::json!({
		"access_token": access_token,
		"token_type": "Bearer",
		"expires_in": authz.access_ttl,
		"scope": scopes.as_string(),
	});
	if let Some(refresh_token) = refresh_token {
		body["refresh_token"] = serde_json::Value::String(refresh_token.to_string());
	}
	let mut response = Json(body).into_response();
	response
		.headers_mut()
		.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
	response
		.headers_mut()
		.insert(header::PRAGMA, "no-cache".parse().unwrap());
	response
}

/// The session cap of `account`: the cap in force and what to do at it.
fn session_cap(state: &ApiState, account: &str) -> SessionCap {
	use crate::limits::Kind;
	let store = state.store();
	let target = store.handle().current().limit_target(account);
	SessionCap {
		cap: store.limits().resolve(Kind::Sessions, &target),
		refuse: store.limits().sessions_when_full(&target) == SessionsWhenFull::Refuse,
	}
}

/// `access_denied` with the reason: the account holds as many sessions as its
/// cap allows and the policy is to refuse a new one (RFC 6749 section 5.2
/// allows an `error_description`).
fn access_denied(reached: &crate::limits::LimitReached) -> Response {
	let body = serde_json::json!({
		"error": "access_denied",
		"error_description": reached.to_string(),
	});
	(StatusCode::BAD_REQUEST, Json(body)).into_response()
}

/// Answer a redeemed device or authorization-code grant: sign the access
/// token and, when refresh tokens are enabled, start a family for it.
/// Fails closed: a store that cannot be written means no token at all.
///
/// The account is held still from the check that it is the one that
/// authorized the grant to the end of the family: a removal of it cannot
/// reserve the account in between, and one already pending refuses the grant.
/// A credential marker that changed since the sign-in that authorized the grant
/// refuses it too, as does a disabled, reset-pending or `api`-closed account.
/// The identifier that authorized it signs the token and names the family; it
/// is not looked up again by name, so a new account that took the name since
/// gets neither.
pub(super) fn grant_tokens(
	state: &ApiState,
	authz: &AuthzServer,
	authorized: &Authorized,
	now: u64,
) -> Response {
	let Authorized {
		account,
		account_id,
		credential_mark,
		scopes,
	} = authorized;
	let account = account.as_str();
	let Ok(held) = state.store().hold_accounts() else {
		return super::oauth_temporarily_unavailable(5);
	};
	if held.removal_pending(account) || held.id_of(account) != *account_id {
		return oauth_error("invalid_grant");
	}
	// The marker recorded at sign-in must still be the account's marker: a
	// credential changed since then refuses the code or device approval, and so
	// does a marker that appears where none was recorded (`None` is compared too).
	// Every account has a marker except receive-only ones; LDAP accounts carry a
	// fixed marker of their own.
	let current_mark = state.store().handle().current().credential_mark(account);
	if current_mark != *credential_mark {
		return oauth_error("invalid_grant");
	}
	// Every account, with or without a marker, must still be usable through
	// `api`: enabled, out of reset, not locked and open to the protocol. This is
	// read while the accounts are still held.
	if !refresh::account_usable(state, account) {
		return oauth_error("invalid_grant");
	}
	let fingerprint = state.store().credential_fingerprint(account);
	let Some(jti) = authz.random_code() else {
		return oauth_error("server_error");
	};
	let Some(access) = authz.issue_token(account, *account_id, scopes, &jti, now, *credential_mark)
	else {
		return oauth_error("server_error");
	};
	let Some(ttl) = authz.refresh_ttl else {
		return token_response(authz, &access, scopes, None);
	};
	// The family is bound to the credential mark that the check above validated,
	// never to a later read of the fingerprint. Only an account with a local
	// credential (a fingerprint) and a mark gets a family; the LDAP directory and
	// receive-only accounts get the short-lived access token alone.
	let Some(credential) = fingerprint.and(*credential_mark).map(refresh::mark_record) else {
		return token_response(authz, &access, scopes, None);
	};
	let (Some(token), Some(family)) = (authz.random_code(), authz.random_code()) else {
		return oauth_error("server_error");
	};
	let scope = scopes.as_string();
	let access_id = Issued::new(&jti, now.saturating_add(authz.access_ttl));
	let first = FirstToken {
		token: &token,
		family: &family,
		account,
		account_id: *account_id,
		scope: &scope,
		credential: &credential,
		access: &access_id,
	};
	let session = session_cap(state, account);
	match refresh::start_family(
		state.data_dir(),
		&first,
		now.saturating_add(ttl),
		now,
		&session,
	) {
		Err(_) => return super::oauth_temporarily_unavailable(5),
		Ok(Started::Full { held: count, cap }) => {
			let reached = crate::limits::LimitReached {
				kind: crate::limits::Kind::Sessions,
				cap,
				subject: format!("account {account}"),
				current: count as u64,
			};
			reached.log(account);
			return access_denied(&reached);
		}
		Ok(Started::Opened) => {}
	}
	token_response(authz, &access, scopes, Some(&token))
}

/// `grant_type=refresh_token` (RFC 6749 section 6): exchange a refresh token for
/// a new access token and a new refresh token. The scope may be narrowed, never
/// widened. Every refusal is `invalid_grant`, whatever its cause.
pub(super) fn redeem_refresh_token(
	state: &ApiState,
	authz: &AuthzServer,
	fields: &HashMap<String, String>,
	now: u64,
) -> Response {
	let Some(ttl) = authz.refresh_ttl else {
		return oauth_error("unsupported_grant_type");
	};
	let presented = fields
		.get("refresh_token")
		.map(String::as_str)
		.unwrap_or("");
	if presented.is_empty() || presented.len() > MAX_REFRESH_TOKEN_CHARS {
		return oauth_error("invalid_request");
	}
	let requested = match fields.get("scope") {
		Some(value) => match Scopes::parse(value) {
			Some(scopes) => Some(scopes),
			None => return oauth_error("invalid_scope"),
		},
		None => None,
	};
	let (Some(next), Some(jti)) = (authz.random_code(), authz.random_code()) else {
		return oauth_error("server_error");
	};
	let access_id = Issued::new(&jti, now.saturating_add(authz.access_ttl));
	// The account is held still from the check of the family to the signature
	// of the token: a removal cannot reserve it in between, and one that is
	// pending refuses the refresh. The token is signed with the identifier the
	// check validated, never with one looked up by name afterwards.
	let Ok(held) = state.store().hold_accounts() else {
		return super::oauth_temporarily_unavailable(5);
	};
	// One directory snapshot serves the whole check: the mark is read from it
	// before any comparison, and the token is signed with that same mark.
	let directory = state.store().handle().current();
	let mut signed_mark = None;
	let outcome = refresh::rotate(
		state.data_dir(),
		presented,
		refresh::Next {
			token: &next,
			access: &access_id,
		},
		ttl,
		now,
		|account, kept, credential| {
			let mark = directory.credential_mark(account);
			if held.removal_pending(account)
				|| !refresh::account_unchanged(state, account, credential, mark)
			{
				return None;
			}
			let bound = refresh::bind(kept, held.id_of(account));
			if bound.is_some() {
				signed_mark = mark;
			}
			bound
		},
		|granted| {
			requested.as_ref().is_none_or(|wanted| {
				Scopes::parse(granted).is_some_and(|granted| wanted.is_subset_of(&granted))
			})
		},
	);
	let (account, scope, account_id) = match outcome {
		Ok(Outcome::Rotated {
			account,
			scope,
			account_id,
		}) => (account, scope, account_id),
		Ok(Outcome::ScopeTooWide) => return oauth_error("invalid_scope"),
		Ok(Outcome::Refused | Outcome::Reuse | Outcome::AccountChanged) => {
			return oauth_error("invalid_grant");
		}
		Err(_) => return super::oauth_temporarily_unavailable(5),
	};
	let scopes = match requested {
		Some(requested) => requested,
		None => match Scopes::parse(&scope) {
			Some(granted) => granted,
			None => return oauth_error("invalid_grant"),
		},
	};
	match authz.issue_token(&account, account_id, &scopes, &jti, now, signed_mark) {
		Some(access) => token_response(authz, &access, &scopes, Some(&next)),
		None => oauth_error("server_error"),
	}
}
