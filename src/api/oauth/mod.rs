//! Built-in OAuth 2.0 authorization server for epistle's own access tokens.
//!
//! epistle is headless (no browser UI), so it issues its own bearer tokens
//! through two grants a CLI / mail client can drive:
//!
//! - the Device Authorization Grant (RFC 8628), with user approval over an
//!   authenticated API endpoint rather than an HTML page, and
//! - the Authorization Code grant with PKCE (RFC 7636, S256 only).
//!
//! Issued tokens are ES256 JWTs signed with the configured `[oauth] signing_key`
//! and carrying the configured `iss`/`aud`; they verify with the very same
//! [`crate::oauth::OauthVerifier`] that accepts OAUTHBEARER tokens, because the
//! signing key's public point is the configured `[oauth] public_key`.
//!
//! Everything fails closed: high-entropy codes from the system CSPRNG, one-time
//! use, bounded expiry, S256-only PKCE, and — when no signing key is configured
//! — the routes are not mounted at all (no unsigned tokens are ever issued).

use std::collections::HashMap;
use std::sync::Mutex;

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::Value;

use crate::jwt::{self, Algorithm};

mod access;
mod device;
mod issue;
mod pkce;
mod refresh;
mod revocation;
mod scopes;
pub(in crate::api) use access::is_jmap_path;
pub(crate) use refresh::{check as check_stores, forget_account};

pub use device::{device_approve, device_authorization};
pub use pkce::{authorize, token};

/// Whether an access token of this server, already verified, opens a mail
/// session at `now`: it holds every scope of `needed` and has not been
/// revoked in `dir`. A token that misses either claim opens nothing.
pub(crate) fn opens_session(
	claims: &crate::jwt::Claims,
	dir: &std::path::Path,
	now: u64,
	needed: &[crate::api::api_keys::Scope],
) -> bool {
	let Some(scopes) = claims.string("scope").and_then(scopes::Scopes::parse) else {
		return false;
	};
	let granted = scopes.into_vec();
	needed.iter().all(|scope| granted.contains(scope))
		&& claims
			.string("jti")
			.is_some_and(|id| revocation::is_live(dir, id, now))
}

/// How long a pending device authorization or authorization code stays valid.
const CODE_TTL_SECS: u64 = 600;
/// Minimum seconds a device-flow client must wait between token polls.
const POLL_INTERVAL_SECS: u64 = 5;

/// Unambiguous alphabet for the human `user_code` (no 0/O/1/I/L).
const USER_CODE_ALPHABET: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ23456789";

/// The authorization-server runtime: the ES256 signing key, the token claims to
/// stamp, and the in-memory grant stores. Present on [`super::ApiState`] only
/// when `[oauth] signing_key` is configured.
pub struct AuthzServer {
	/// Base64-decoded PKCS#8 DER ES256 private key used to sign access tokens.
	signing_key: Vec<u8>,
	/// Public point derived from this server's signing key; never an external IdP key.
	public_key: Vec<u8>,
	/// `iss` claim stamped on issued tokens (the configured OAuth issuer).
	issuer: String,
	/// `aud` claim stamped on issued tokens (the configured OAuth audience).
	audience: String,
	/// Pending device authorizations, keyed by the opaque `device_code`.
	devices: Mutex<HashMap<String, DeviceGrant>>,
	/// Issued, not-yet-redeemed authorization codes, keyed by the `code`.
	codes: Mutex<HashMap<String, AuthCode>>,
	/// Lifetime of an issued access token, in seconds.
	access_ttl: u64,
	/// Lifetime of a refresh token in seconds; `None` issues none.
	refresh_ttl: Option<u64>,
	rng: SystemRandom,
}

/// A pending device authorization (RFC 8628 §3.2).
struct DeviceGrant {
	scopes: scopes::Scopes,
	/// The human code the user types into the approval endpoint.
	user_code: String,
	/// Set to the approved account identity once approved; `None` while pending.
	approved_account: Option<String>,
	/// The identifier the approving account held when it approved, when it
	/// held one. A grant redeemed after the account was removed and the name
	/// taken again is refused, not issued to the new account.
	approved_id: Option<crate::directory_store::AccountId>,
	/// The credential marker of the approving account, read from the same
	/// directory snapshot that checked its password. A grant redeemed after
	/// that credential changed is refused. `None` only for receive-only
	/// accounts, which carry no marker; LDAP accounts carry a fixed one.
	credential_mark: Option<u64>,
	/// Unix seconds after which this grant is expired.
	expires_at: u64,
	/// Earliest Unix second the client may poll the token endpoint again.
	next_poll_at: u64,
	/// Who started the flow (an IPv4 address or an IPv6 /64), for the
	/// per-client cap; `None` when the peer address was not available.
	client: Option<(bool, u64)>,
	/// The client the request named, empty when none was kept (see [`client_label`]).
	client_id: String,
}

/// An issued authorization code bound to an account and a PKCE challenge.
struct AuthCode {
	scopes: scopes::Scopes,
	/// The authenticated account the code was issued for.
	account: String,
	/// The identifier that account held when the code was issued, when it
	/// held one (see [`DeviceGrant::approved_id`]).
	account_id: Option<crate::directory_store::AccountId>,
	/// The credential marker the account had when its password was checked,
	/// read from that same directory snapshot. A code redeemed after the
	/// credential changed is refused. `None` only for receive-only accounts,
	/// which carry no marker; LDAP accounts carry a fixed one.
	credential_mark: Option<u64>,
	/// The S256 `code_challenge` the redeeming `code_verifier` must match.
	code_challenge: String,
	/// Unix seconds after which this code is expired.
	expires_at: u64,
	/// The `redirect_uri` the authorization request carried. When it carried
	/// one, the redemption has to carry the same (RFC 6749 section 4.1.3).
	redirect_uri: Option<String>,
	/// Who asked for the code (an IPv4 address or an IPv6 /64), for the
	/// per-client cap; `None` when the peer address was not available.
	client: Option<(bool, u64)>,
	/// The client the request named, empty when none was kept (see [`client_label`]).
	client_id: String,
}

/// The client identifier of a request, kept as the request named it when it is
/// a plain, bounded string; anything else is kept as empty, never replaced.
pub(super) fn client_label(value: Option<&String>) -> String {
	value
		.filter(|id| !id.is_empty() && id.len() <= 256 && !id.chars().any(char::is_control))
		.cloned()
		.unwrap_or_default()
}

/// Whether a redemption names the client a code or a device grant is bound to;
/// one asked for without a `client_id` is bound to none.
pub(super) fn same_client(bound: &str, named: Option<&String>) -> bool {
	bound.is_empty() || named.is_some_and(|id| id == bound)
}

/// What a redeemed grant stands for: the account that authorized it, the
/// identifier that account held when it did, and the scopes. The identifier
/// travels from the authorization to the token, and is never looked up again
/// by name in between.
struct Authorized {
	account: String,
	account_id: Option<crate::directory_store::AccountId>,
	/// The credential marker recorded at authorization; `None` only for
	/// receive-only accounts (see [`AuthCode::credential_mark`]).
	credential_mark: Option<u64>,
	scopes: scopes::Scopes,
}

impl AuthzServer {
	/// Build the authorization server from the base64 PKCS#8 ES256 signing key and
	/// the issuer/audience to stamp on issued tokens. Returns `None` if the key is
	/// not valid base64 or not a usable ES256 key (fail closed: no server, no tokens).
	pub fn new(
		signing_key_b64: &str,
		issuer: impl Into<String>,
		audience: impl Into<String>,
	) -> Option<Self> {
		let signing_key = base64::engine::general_purpose::STANDARD
			.decode(signing_key_b64.trim())
			.ok()?;
		use ring::signature::KeyPair;
		let pair = ring::signature::EcdsaKeyPair::from_pkcs8(
			&ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
			&signing_key,
			&SystemRandom::new(),
		)
		.ok()?;
		let public_key = pair.public_key().as_ref().to_vec();
		Some(AuthzServer {
			signing_key,
			public_key,
			issuer: issuer.into(),
			audience: audience.into(),
			devices: Mutex::new(HashMap::new()),
			codes: Mutex::new(HashMap::new()),
			access_ttl: crate::config::DEFAULT_ACCESS_TTL_SECS,
			refresh_ttl: None,
			rng: SystemRandom::new(),
		})
	}

	/// Set the token lifetimes from `[oauth]`, already validated by the loader:
	/// the access token's in seconds, and the refresh token's, where `None`
	/// issues no refresh token.
	pub fn with_lifetimes(mut self, access_ttl: u64, refresh_ttl: Option<u64>) -> Self {
		self.access_ttl = access_ttl;
		self.refresh_ttl = refresh_ttl;
		self
	}

	/// Sign an access-token JWT for `account`, valid for the access token
	/// lifetime from `now`, with the identifier `jti`. The caller keeps `jti`
	/// with the refresh family the token came from, so that revoking the family
	/// revokes the token too. The `sub` is the account name, which the verifier
	/// of this server's own tokens returns as the identity. When the account
	/// holds an internal identifier, the `aid` claim carries it, and the API
	/// refuses the token once the account with that name holds another one (see
	/// `access::oauth_principal`). `None` only if signing fails (fail closed).
	fn issue_token(
		&self,
		account: &str,
		account_id: Option<crate::directory_store::AccountId>,
		scopes: &scopes::Scopes,
		jti: &str,
		now: u64,
		mark: Option<u64>,
	) -> Option<String> {
		let mut claims = serde_json::json!({
			"sub": account,
			"iss": self.issuer,
			"aud": self.audience,
			"iat": now,
			"exp": now.checked_add(self.access_ttl)?,
			"scope": scopes.as_string(),
			"jti": jti,
		});
		if let Some(id) = account_id {
			claims["aid"] = serde_json::Value::String(id.to_string());
		}
		if let Some(mark) = mark {
			claims["cg"] = serde_json::Value::String(mark.to_string());
		}
		jwt::sign(&claims, Algorithm::Es256, &self.signing_key).ok()
	}

	/// A high-entropy URL-safe opaque code (32 bytes from the CSPRNG). `None` if
	/// the CSPRNG fails (fail closed — no low-entropy fallback).
	fn random_code(&self) -> Option<String> {
		let mut bytes = [0u8; 32];
		self.rng.fill(&mut bytes).ok()?;
		Some(B64URL.encode(bytes))
	}

	/// A short human `user_code` (`XXXX-XXXX`) from the unambiguous alphabet,
	/// drawn via rejection sampling to avoid modulo bias. With 28 chars in
	/// the alphabet, `256 % 28 = 4` would otherwise make the first 4 chars
	/// appear 10/256 of the time vs 9/256 for the rest (a 1.111× bias).
	/// Rejecting any byte ≥ `256 - (256 % 28)` (= 252) and remapping the
	/// remainder with `byte % 28` makes every char exactly 9/252 of the
	/// valid bytes. `None` if the CSPRNG fails (fail closed).
	fn random_user_code(&self) -> Option<String> {
		let chars =
			random_user_code_chars_with(USER_CODE_ALPHABET, 8, |buf| self.rng.fill(buf).ok())?;
		let mut out = String::with_capacity(9);
		for (i, b) in chars.into_iter().enumerate() {
			if i == 4 {
				out.push('-');
			}
			out.push(b as char);
		}
		Some(out)
	}
}

/// Draw `count` characters from `alphabet` uniformly at random via rejection
/// sampling over a CSPRNG byte source. Bytes `≥ 256 - (256 % alphabet.len())`
/// are discarded so that `byte % alphabet.len()` is uniform — the naive
/// `byte % len` over a CSPRNG byte has a bias of `(256 % len) / 256` toward
/// the first `256 % len` alphabet slots (with the 28-char user_code alphabet
/// that's 4/256 = a 1.111× bias toward `B`, `C`, `D`, `F`). `None` if the
/// byte source fails (fail closed).
fn random_user_code_chars_with(
	alphabet: &[u8],
	count: usize,
	mut fill: impl FnMut(&mut [u8; 1]) -> Option<()>,
) -> Option<Vec<u8>> {
	let len = alphabet.len();
	let threshold = 256 - (256 % len);
	let mut out = Vec::with_capacity(count);
	let mut byte = [0u8; 1];
	while out.len() < count {
		fill(&mut byte)?;
		if byte[0] < threshold as u8 {
			out.push(alphabet[(byte[0] as usize) % len]);
		}
	}
	Some(out)
}

/// Parse a request body that is either `application/x-www-form-urlencoded` or
/// `application/json` (an object of string values) into a field map. Anything
/// else, or a malformed body, yields an empty map — the handler then rejects on
/// the missing required field (fail closed, no panic on hostile input).
pub(crate) fn parse_fields(headers: &HeaderMap, body: &Bytes) -> HashMap<String, String> {
	let content_type = headers
		.get(header::CONTENT_TYPE)
		.and_then(|value| value.to_str().ok())
		.unwrap_or("");
	if content_type.contains("application/json") {
		match serde_json::from_slice::<Value>(body) {
			Ok(Value::Object(map)) => map
				.into_iter()
				.filter_map(|(k, v)| match v.as_str() {
					Some(s) => Some((k, s.to_string())),
					// An explicit malformed scope must not become an omitted
					// scope and silently receive the default read permission.
					None if k == "scope" => Some((k, String::new())),
					None => None,
				})
				.collect(),
			_ => HashMap::new(),
		}
	} else {
		// Treat everything else as form-encoded (the OAuth default media type).
		parse_form(body)
	}
}

/// Parse an `application/x-www-form-urlencoded` body into a field map, decoding
/// `+` to space and `%XX` escapes. Self-contained (no extra dependency); bad
/// escapes are passed through literally rather than panicking.
fn parse_form(body: &[u8]) -> HashMap<String, String> {
	let text = String::from_utf8_lossy(body);
	let mut fields = HashMap::new();
	for pair in text.split('&') {
		if pair.is_empty() {
			continue;
		}
		let (key, value) = match pair.split_once('=') {
			Some((k, v)) => (form_decode(k), form_decode(v)),
			None => (form_decode(pair), String::new()),
		};
		fields.entry(key).or_insert(value);
	}
	fields
}

/// Decode one `application/x-www-form-urlencoded` token.
fn form_decode(token: &str) -> String {
	let bytes = token.as_bytes();
	let mut out = Vec::with_capacity(bytes.len());
	let mut i = 0;
	while i < bytes.len() {
		match bytes[i] {
			b'+' => out.push(b' '),
			b'%' if i + 2 < bytes.len() => {
				let hi = (bytes[i + 1] as char).to_digit(16);
				let lo = (bytes[i + 2] as char).to_digit(16);
				match (hi, lo) {
					(Some(hi), Some(lo)) => {
						out.push((hi * 16 + lo) as u8);
						i += 2;
					}
					_ => out.push(b'%'),
				}
			}
			other => out.push(other),
		}
		i += 1;
	}
	String::from_utf8_lossy(&out).into_owned()
}

/// An RFC 6749 / 8628 OAuth error response: `{"error": "..."}` with HTTP 400
/// (or 429 for `slow_down` and `temporarily_unavailable`). The body never
/// reveals which of several inputs was wrong beyond the registered error
/// code.
pub(crate) fn oauth_error(code: &'static str) -> Response {
	let status = if matches!(code, "slow_down" | "temporarily_unavailable") {
		StatusCode::TOO_MANY_REQUESTS
	} else {
		StatusCode::BAD_REQUEST
	};
	(status, Json(serde_json::json!({ "error": code }))).into_response()
}

/// Why a grant was not redeemed: what the token endpoint answers instead.
pub(crate) enum Refusal {
	/// An RFC 6749 / 8628 error code.
	Error(&'static str),
	/// `slow_down`, with the seconds to wait.
	SlowDown(u64),
}

impl Refusal {
	/// The response that carries this refusal.
	pub(crate) fn response(self) -> Response {
		match self {
			Refusal::Error(code) => oauth_error(code),
			Refusal::SlowDown(seconds) => oauth_rate_limited(seconds),
		}
	}
}

/// OAuth throttling response with the remaining wait in whole seconds.
fn oauth_rate_limited(seconds: u64) -> Response {
	throttled("slow_down", seconds)
}

/// A refusal because the server is at a cap it cannot lift right now
/// (RFC 6749 section 4.1.2.1 `temporarily_unavailable`): nothing was stored,
/// and the client is told how long to wait.
pub(crate) fn oauth_temporarily_unavailable(seconds: u64) -> Response {
	throttled("temporarily_unavailable", seconds)
}

/// A throttled OAuth answer: the error code and the wait in `Retry-After`.
fn throttled(code: &'static str, seconds: u64) -> Response {
	let mut response = oauth_error(code);
	response
		.headers_mut()
		.insert(header::RETRY_AFTER, seconds.into());
	response
}

/// Build the public OAuth router (the `token` and `device_authorization`
/// endpoints; no auth — the codes are the credential). Mounted only when the
/// authorization server is configured.
pub fn public_router() -> Router<super::ApiState> {
	Router::new()
		.route("/oauth/token", post(token))
		.route("/oauth/revoke", post(revocation::revoke))
		.route("/oauth/device_authorization", post(device_authorization))
}

/// Build the authenticated OAuth router (device approval and the PKCE authorize
/// endpoint; the caller proves an account identity with its credentials).
pub fn authenticated_router() -> Router<super::ApiState> {
	Router::new()
		.route("/oauth/device/approve", post(device_approve))
		.route("/oauth/authorize", post(authorize))
}

#[cfg(test)]
mod tests;
