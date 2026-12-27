//! Only locally issued, scoped access tokens authenticate JMAP.

use crate::api::{ApiState, Credential, Principal};
use crate::directory_store::AccountId;
use crate::jwt::{self, Algorithm, Claims, Validation};

impl super::AuthzServer {
	/// Verify before interpreting any application claims. Refusals disclose nothing.
	pub(super) fn access_claims(&self, token: &str, now: u64) -> Option<Claims> {
		if token.is_empty()
			|| token.len() > 1024
			|| self.issuer.is_empty()
			|| self.audience.is_empty()
		{
			return None;
		}
		let claims = jwt::validate(
			token,
			Algorithm::Es256,
			&self.public_key,
			&Validation {
				now,
				issuer: Some(&self.issuer),
				audience: Some(&self.audience),
			},
		)
		.ok()?;
		let issued = claims.raw.get("iat")?.as_u64()?;
		let expires = claims.raw.get("exp")?.as_u64()?;
		if let Some(nbf) = claims.raw.get("nbf")
			&& nbf.as_u64()? > now
		{
			return None;
		}
		if issued > now || expires <= issued || expires - issued > self.access_ttl {
			return None;
		}
		let subject = claims.string("sub")?;
		if subject.is_empty() || subject.chars().any(char::is_control) {
			return None;
		}
		super::scopes::Scopes::parse(claims.string("scope")?)?;
		// A token bound to an account identifier carries a well-formed one.
		if let Some(bound) = claims.raw.get("aid") {
			bound.as_str()?.parse::<AccountId>().ok()?;
		}
		let id = claims.string("jti")?;
		if id.len() != 43
			|| !id
				.bytes()
				.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
		{
			return None;
		}
		Some(claims)
	}
}

/// Whether `account` may still reach the `api` protocol, which JMAP belongs
/// to. An access token and a refresh family both ask it, so an account the
/// operator closed to `api` keeps neither. With no directory attached there
/// is no allowlist to read, and the answer is yes.
pub(super) fn api_protocol_allowed(state: &ApiState, account: &str) -> bool {
	state.directory_snapshot().is_none_or(|directory| {
		directory.is_protocol_allowed(account, crate::config::Protocol::Api)
	})
}

impl ApiState {
	/// Called at HTTP authentication and again when a long-lived stream rechecks.
	pub(in crate::api) fn oauth_principal(
		&self,
		token: &str,
		client_ip: Option<std::net::IpAddr>,
	) -> Option<Principal> {
		let now = std::time::SystemTime::now()
			.duration_since(std::time::UNIX_EPOCH)
			.ok()?
			.as_secs();
		let claims = self.authz()?.access_claims(token, now)?;
		if !super::revocation::is_live(self.data_dir(), claims.string("jti")?, now) {
			return None;
		}
		let account = claims.string("sub")?;
		if self.store().is_locked(account) || !self.accounts().iter().any(|a| a.name == account) {
			return None;
		}
		if !api_protocol_allowed(self, account) {
			return None;
		}
		// A token is the token of the account generation it was issued to. The
		// `aid` claim names it, and it has to be the identifier the account
		// with that name holds now: a new account that took the name of a
		// removed one holds another, and an account that holds one refuses a
		// token that names none, so a token issued before the identifier was
		// kept stops working once the account has one. A token with no `aid`
		// is judged by the name only while the account holds no identifier
		// (an account of an external directory).
		let bound = match claims.raw.get("aid") {
			Some(value) => Some(value.as_str()?.parse::<AccountId>().ok()?),
			None => None,
		};
		if self.store().account_id(account) != bound {
			return None;
		}
		// A token issued with a directory carries the credential mark its
		// account had then. A password or second-factor change, a sign-out or
		// a removal moves the mark and ends the token. The mark is read from
		// the directory in memory, never from disk.
		if let Some(value) = claims.raw.get("cg") {
			let mark = value.as_str()?.parse::<u64>().ok()?;
			if self
				.directory_snapshot()
				.is_some_and(|directory| directory.credential_mark(account) != Some(mark))
			{
				return None;
			}
		}
		let scopes = super::scopes::Scopes::parse(claims.string("scope")?)?.into_vec();
		Some(Principal::of_oauth(
			account.to_owned(),
			scopes,
			Credential {
				token: token.to_owned(),
				client_ip,
			},
		))
	}
}

pub(in crate::api) fn is_jmap_path(path: &str) -> bool {
	path == "/.well-known/jmap" || path.starts_with("/jmap/")
}
