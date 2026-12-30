//! The Authorization Code grant with PKCE (RFC 7636, S256 only) and the shared
//! `POST /oauth/token` endpoint.
//!
//! - `POST /oauth/authorize` (authenticated by account credentials, since epistle
//!   is headless): issue a one-time `authorization_code` bound to the account and
//!   the supplied S256 `code_challenge`.
//! - `POST /oauth/token` dispatches on `grant_type` to either the device-code
//!   redemption ([`super::device::redeem_device_code`]) or the authorization-code
//!   redemption here, verifying the PKCE `code_verifier`.

use std::time::{SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::extract::{ConnectInfo, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;

use super::issue::{grant_tokens, redeem_refresh_token};
use super::{AuthCode, CODE_TTL_SECS, oauth_error, parse_fields};
use crate::api::ApiState;
use crate::util::constant_time;

/// The grant-type identifier for the device-code flow (RFC 8628 §3.4).
const DEVICE_CODE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// The length of an S256 `code_challenge`: `BASE64URL(SHA256(code_verifier))`
/// is 32 bytes, which base64url without padding writes as exactly 43
/// characters (RFC 7636 §4.2). A challenge of any other length is not the
/// digest of any verifier and is refused before it is stored.
pub(super) const S256_CHALLENGE_CHARS: usize = 43;

/// Authorization codes alive at once, over all accounts and clients. A code
/// is a few hundred bytes, so this bounds the memory an authenticated caller
/// can pin, and the scan every insert does under the lock.
pub(super) const MAX_AUTH_CODES: usize = 10_000;
/// Authorization codes alive at once for one account. A client redeems the
/// code it just asked for; a hundred unredeemed ones from one identity are
/// already abnormal.
pub(super) const MAX_CODES_PER_ACCOUNT: usize = 100;
/// Authorization codes alive at once for one client (an IPv4 address or an
/// IPv6 /64), over every account that client authenticates. A shared office
/// or carrier NAT serves several accounts, so this is looser than the
/// per-account cap.
pub(super) const MAX_CODES_PER_CLIENT: usize = 50;

/// Current Unix time in seconds (0 on the impossible pre-epoch clock).
fn now_secs() -> u64 {
	SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.map(|d| d.as_secs())
		.unwrap_or(0)
}

/// `POST /oauth/authorize` (authenticated): issue an authorization code bound to
/// the authenticated account and the S256 `code_challenge`. The caller proves an
/// account identity with `login`+`password` (form/JSON) or HTTP Basic.
///
/// Fail-closed: only `code_challenge_method=S256` is accepted (plain is
/// rejected); the challenge has to be the 43-character digest of RFC 7636
/// §4.2; bad credentials are rejected; the issued code is single-use and
/// short-lived, and the pool of codes waiting for a redemption is capped.
pub async fn authorize(
	State(state): State<ApiState>,
	ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
	headers: HeaderMap,
	body: axum::body::Bytes,
) -> Response {
	let client_ip = state.effective_client_ip(Some(peer), &headers);
	let Some(authz) = state.authz() else {
		return oauth_error("invalid_request");
	};
	let fields = parse_fields(&headers, &body);
	let Some(scopes) = super::scopes::Scopes::requested(fields.get("scope").map(String::as_str))
	else {
		return oauth_error("invalid_scope");
	};

	// S256 only: a missing or `plain` method is rejected (RFC 7636 §4.3 downgrade
	// protection — we never accept the weaker transformation).
	if fields.get("code_challenge_method").map(String::as_str) != Some("S256") {
		return oauth_error("invalid_request");
	}
	// This endpoint answers with JSON and never redirects, so a `redirect_uri`
	// is only echoed by clients that always send one. It still has to be an
	// absolute URI of a plain scheme, without control characters, or it is
	// refused: nothing downstream should ever be handed a script URL or a
	// header-splitting value.
	if let Some(uri) = fields.get("redirect_uri")
		&& !valid_redirect_uri(uri)
	{
		return oauth_error("invalid_request");
	}
	let code_challenge = fields.get("code_challenge").cloned().unwrap_or_default();
	// The challenge of an S256 flow is the digest of the verifier, so it has
	// one exact shape (RFC 7636 §4.2). A megabyte of it is refused here,
	// before it is stored and before the credential is even checked.
	if !valid_challenge(&code_challenge)
		|| fields
			.get("client_id")
			.map(String::is_empty)
			.unwrap_or(true)
	{
		return oauth_error("invalid_request");
	}

	let Some((login, password)) = super::device::account_credentials_pub(&headers, &fields) else {
		return oauth_error("invalid_grant");
	};
	// OAuth bypasses bearer authentication, so resolve the same effective IP
	// explicitly for credential restrictions, bans and audit events.
	// The password check and the marker are read from one snapshot, so the
	// marker belongs to the credential that was just checked.
	let directory = state.store().handle().current();
	let Some(account) =
		directory.authenticate_with_ip(&login, &password, client_ip, crate::config::Protocol::Api)
	else {
		return oauth_error("invalid_grant");
	};

	let Some(code) = authz.random_code() else {
		return oauth_error("server_error");
	};
	let now = now_secs();
	let account_id = state.store().account_id(&account);
	let credential_mark = directory.credential_mark(&account);
	let grant = AuthCode {
		scopes,
		account,
		account_id,
		credential_mark,
		code_challenge,
		expires_at: now + CODE_TTL_SECS,
		redirect_uri: fields.get("redirect_uri").cloned(),
		client: client_ip.map(super::device::client_bucket),
		client_id: super::client_label(fields.get("client_id")),
	};
	// The codes live until they are redeemed, so the pool is bounded: a cap
	// that is reached refuses the request and stores nothing.
	if let Err(seconds) = admit(&authz.codes, code.clone(), grant, now) {
		return super::oauth_temporarily_unavailable(seconds);
	}
	let mut response = serde_json::json!({ "code": code });
	if let Some(state_param) = fields.get("state") {
		response["state"] = serde_json::Value::String(state_param.clone());
	}
	Json(response).into_response()
}

/// A `code_challenge` for S256 (RFC 7636 §4.2): exactly 43 characters of the
/// base64url alphabet (`A-Z a-z 0-9 - _`), which is what
/// `BASE64URL(SHA256(code_verifier))` writes. A shorter or longer string, or
/// one carrying a character outside the alphabet, cannot be the digest of
/// any verifier: it is refused before it is stored.
fn valid_challenge(challenge: &str) -> bool {
	challenge.len() == S256_CHALLENGE_CHARS
		&& challenge
			.bytes()
			.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// Store `code` under the caps, or refuse and say how long to wait.
///
/// The policy, whole:
/// 1. Expired codes are swept first. Nobody redeemed them, and they would
///    otherwise count against the caps (and against memory) for as long as
///    the server runs.
/// 2. The pool holds at most [`MAX_AUTH_CODES`] codes, one account at most
///    [`MAX_CODES_PER_ACCOUNT`] and one client at most
///    [`MAX_CODES_PER_CLIENT`].
/// 3. A cap that is reached refuses the request with the seconds until the
///    codes counting against it expire. Nothing is stored.
///
/// Unlike the device flow, no code is evicted to make room: an authorization
/// code is bound to one account, one challenge and one `redirect_uri`, so
/// dropping one would hand its redemption to the wrong client.
fn admit(
	codes: &std::sync::Mutex<std::collections::HashMap<String, AuthCode>>,
	code: String,
	grant: AuthCode,
	now: u64,
) -> Result<(), u64> {
	let mut codes = codes.lock().unwrap_or_else(|p| p.into_inner());
	codes.retain(|_, c| c.expires_at > now);
	let client = grant.client;
	let mut per_account = 0usize;
	let mut per_client = 0usize;
	let mut account_wait = u64::MAX;
	let mut client_wait = u64::MAX;
	let mut pool_wait = u64::MAX;
	for c in codes.values() {
		let left = c.expires_at.saturating_sub(now);
		pool_wait = pool_wait.min(left);
		if c.account == grant.account {
			per_account += 1;
			account_wait = account_wait.min(left);
		}
		if c.client == client {
			per_client += 1;
			client_wait = client_wait.min(left);
		}
	}
	if codes.len() >= MAX_AUTH_CODES {
		return Err(pool_wait);
	}
	if per_account >= MAX_CODES_PER_ACCOUNT {
		return Err(account_wait);
	}
	if per_client >= MAX_CODES_PER_CLIENT {
		return Err(client_wait);
	}
	codes.insert(code, grant);
	Ok(())
}

/// `POST /oauth/token` (public): dispatch on `grant_type` and return a signed
/// JWT access token on success, or an RFC 6749/8628 error JSON otherwise.
pub async fn token(
	State(state): State<ApiState>,
	headers: HeaderMap,
	body: axum::body::Bytes,
) -> Response {
	let Some(authz) = state.authz() else {
		return oauth_error("invalid_request");
	};
	let fields = parse_fields(&headers, &body);
	match fields.get("grant_type").map(String::as_str) {
		Some(DEVICE_CODE_GRANT) => {
			let device_code = fields.get("device_code").map(String::as_str).unwrap_or("");
			if device_code.is_empty() {
				return oauth_error("invalid_request");
			}
			let client_id = fields.get("client_id");
			match super::device::redeem_device_code(authz, device_code, client_id) {
				Ok(authorized) => grant_tokens(&state, authz, &authorized, now_secs()),
				Err(refusal) => refusal.response(),
			}
		}
		Some("authorization_code") => match redeem_authorization_code(authz, &fields) {
			Ok(authorized) => grant_tokens(&state, authz, &authorized, now_secs()),
			Err(refusal) => refusal.response(),
		},
		Some("refresh_token") => redeem_refresh_token(&state, authz, &fields, now_secs()),
		_ => oauth_error("unsupported_grant_type"),
	}
}

/// Verify a PKCE `code_verifier` against the stored S256 `code_challenge`, one-
/// time-use the code, and name the account and scopes to issue tokens for.
/// Fail-closed: a mismatched verifier or an expired or already-redeemed code
/// is refused with the answer to send.
fn redeem_authorization_code(
	authz: &super::AuthzServer,
	fields: &std::collections::HashMap<String, String>,
) -> Result<super::Authorized, super::Refusal> {
	let code = fields.get("code").map(String::as_str).unwrap_or("");
	let verifier = fields
		.get("code_verifier")
		.map(String::as_str)
		.unwrap_or("");
	if code.is_empty() || verifier.is_empty() {
		return Err(super::Refusal::Error("invalid_request"));
	}
	let now = now_secs();
	// Remove the code up front: even on a verifier mismatch it is consumed, so a
	// stolen code cannot be brute-forced across requests (one-time, always).
	let stored = authz
		.codes
		.lock()
		.unwrap_or_else(|p| p.into_inner())
		.remove(code);
	let Some(stored) = stored else {
		return Err(super::Refusal::Error("invalid_grant"));
	};
	if stored.expires_at <= now {
		return Err(super::Refusal::Error("invalid_grant"));
	}
	// RFC 6749 section 4.1.3: a code issued for a redirect_uri is redeemed with
	// the same one, byte for byte.
	if let Some(bound) = &stored.redirect_uri
		&& fields.get("redirect_uri") != Some(bound)
	{
		return Err(super::Refusal::Error("invalid_grant"));
	}
	// RFC 6749 section 4.1.3: a code is redeemed by the client it was issued to.
	if !super::same_client(&stored.client_id, fields.get("client_id")) {
		return Err(super::Refusal::Error("invalid_grant"));
	}
	// A verifier outside RFC 7636 section 4.1 cannot be the one the challenge
	// came from, and it is refused before it is hashed. The code is already
	// consumed, like on any other mismatch.
	if !valid_verifier(verifier) {
		return Err(super::Refusal::Error("invalid_grant"));
	}
	// BASE64URL(SHA256(code_verifier)) == code_challenge (RFC 7636 §4.6).
	let digest = ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes());
	let computed = B64URL.encode(digest.as_ref());
	if !constant_time::eq(computed.as_bytes(), stored.code_challenge.as_bytes()) {
		return Err(super::Refusal::Error("invalid_grant"));
	}
	Ok(super::Authorized {
		account: stored.account,
		account_id: stored.account_id,
		credential_mark: stored.credential_mark,
		scopes: stored.scopes,
	})
}

/// A `code_verifier` as RFC 7636 section 4.1 writes it: 43 to 128 characters
/// of the unreserved set. Anything longer or odder is refused before it is
/// hashed, so a megabyte of verifier costs nothing.
fn valid_verifier(verifier: &str) -> bool {
	(43..=128).contains(&verifier.len())
		&& verifier
			.bytes()
			.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'))
}

/// An absolute `http`, `https` or application URI (`scheme:` followed by
/// something), short, with no control character, space or backslash. Not a
/// scheme that runs code in a browser, and not a network-path reference.
fn valid_redirect_uri(uri: &str) -> bool {
	if uri.is_empty() || uri.len() > 2048 {
		return false;
	}
	if uri
		.bytes()
		.any(|byte| byte <= b' ' || byte == 0x7f || byte == b'\\')
	{
		return false;
	}
	let Some((scheme, rest)) = uri.split_once(':') else {
		return false;
	};
	let scheme_ok = scheme
		.bytes()
		.next()
		.is_some_and(|first| first.is_ascii_alphabetic())
		&& scheme
			.bytes()
			.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'));
	let scheme = scheme.to_ascii_lowercase();
	scheme_ok
		&& !rest.is_empty()
		&& !matches!(scheme.as_str(), "javascript" | "data" | "vbscript" | "file")
}
