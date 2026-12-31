//! Time-based one-time passwords (TOTP, RFC 6238) for two-factor auth.
//!
//! The shared secret is HMAC'd with a time counter to derive a short numeric
//! code; verification accepts a small window of adjacent steps for clock skew.
//! HMAC-SHA1 is the de-facto standard authenticator-app algorithm.

use ring::hmac;

use crate::util::constant_time;
use crate::util::secret::Secret;

/// The HOTP/TOTP step in seconds (RFC 6238 default).
pub const STEP_SECONDS: u64 = 30;
/// Number of code digits (RFC 6238 default).
pub const DIGITS: u32 = 6;
/// Adjacent steps accepted on each side for clock skew.
pub const SKEW_WINDOW: u64 = 1;

/// The HOTP value for `secret` at `counter` (RFC 4226 §5.3).
pub fn hotp(secret: &[u8], counter: u64, digits: u32) -> u32 {
	let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
	let mac = hmac::sign(&key, &counter.to_be_bytes());
	let digest = mac.as_ref();
	// Dynamic truncation: low 4 bits of the last byte pick a 4-byte offset.
	let offset = (digest[digest.len() - 1] & 0x0f) as usize;
	let binary = (u32::from(digest[offset] & 0x7f) << 24)
		| (u32::from(digest[offset + 1]) << 16)
		| (u32::from(digest[offset + 2]) << 8)
		| u32::from(digest[offset + 3]);
	binary % 10u32.pow(digits)
}

/// The current TOTP code for `secret` at `now_secs`.
pub fn totp(secret: &[u8], now_secs: u64) -> u32 {
	hotp(secret, now_secs / STEP_SECONDS, DIGITS)
}

/// Whether `code` is valid for `secret` at `now_secs`, accepting `SKEW_WINDOW`
/// adjacent steps. Compared in constant time over the formatted digits.
pub fn verify(secret: &[u8], code: u32, now_secs: u64) -> bool {
	matching_step(secret, code, now_secs).is_some()
}

/// The time step `code` belongs to within the window [`verify`] accepts, the
/// latest one when several share the code.
pub fn matching_step(secret: &[u8], code: u32, now_secs: u64) -> Option<u64> {
	let counter = now_secs / STEP_SECONDS;
	let expected = format!("{code:0width$}", width = DIGITS as usize);
	let low = counter.saturating_sub(SKEW_WINDOW);
	(low..=counter.saturating_add(SKEW_WINDOW))
		.rev()
		.find(|&step| {
			let candidate = format!(
				"{:0width$}",
				hotp(secret, step, DIGITS),
				width = DIGITS as usize
			);
			constant_time::eq(candidate.as_bytes(), expected.as_bytes())
		})
}

/// The time step of `code` as typed for the base32 `secret`: `None` unless it
/// is six digits that are a code of the secret at `now_secs`.
pub fn accepted_step(secret: &str, code: &str, now_secs: u64) -> Option<u64> {
	if code.len() != DIGITS as usize || !code.bytes().all(|byte| byte.is_ascii_digit()) {
		return None;
	}
	let key = decode_base32_secret(secret)?;
	matching_step(&key, code.parse().ok()?, now_secs)
}

/// A fresh base32 secret of 20 random bytes; `None` when the CSPRNG fails.
pub fn new_secret() -> Option<String> {
	use ring::rand::SecureRandom;
	let mut bytes = Secret::new([0u8; 20]);
	ring::rand::SystemRandom::new().fill(&mut bytes[..]).ok()?;
	Some(encode_base32(&bytes[..]))
}

/// The `otpauth://` URI an authenticator app reads for `account`. The issuer
/// and the account are percent-encoded, so no value can end the label, start a
/// fragment or add a query parameter.
pub fn provisioning_uri(issuer: &str, account: &str, secret: &str) -> String {
	let issuer = crate::util::percent::encode(issuer.as_bytes(), unreserved);
	let account = crate::util::percent::encode(account.as_bytes(), unreserved);
	format!("otpauth://totp/{issuer}:{account}?secret={secret}&issuer={issuer}")
}

/// The RFC 3986 unreserved set: ASCII letters, digits, `-`, `.`, `_` and `~`.
fn unreserved(byte: u8) -> bool {
	byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

/// Encode bytes as an RFC 4648 base32 string (no padding).
pub fn encode_base32(bytes: &[u8]) -> String {
	const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
	let mut out = String::new();
	let mut bits = 0u32;
	let mut nbits = 0u32;
	for &byte in bytes {
		bits = (bits << 8) | u32::from(byte);
		nbits += 8;
		while nbits >= 5 {
			nbits -= 5;
			out.push(ALPHABET[((bits >> nbits) & 0x1f) as usize] as char);
		}
	}
	if nbits > 0 {
		out.push(ALPHABET[((bits << (5 - nbits)) & 0x1f) as usize] as char);
	}
	out
}

/// Decode an RFC 4648 base32 secret (no padding required, case-insensitive).
pub fn decode_base32_secret(secret: &str) -> Option<Secret<Vec<u8>>> {
	const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
	let mut bits = 0u32;
	let mut nbits = 0u32;
	// Sized up front: a buffer that grows leaves copies of the seed behind.
	let mut out = Secret::new(Vec::with_capacity(secret.len() * 5 / 8));
	for ch in secret.bytes() {
		if ch == b'=' || ch == b' ' {
			continue;
		}
		let value = ALPHABET
			.iter()
			.position(|&a| a == ch.to_ascii_uppercase())? as u32;
		bits = (bits << 5) | value;
		nbits += 5;
		if nbits >= 8 {
			nbits -= 8;
			out.push((bits >> nbits) as u8);
		}
	}
	Some(out)
}

#[cfg(test)]
mod tests;
