//! The digest a key is stored as, and the check of a presented secret
//! against it.

/// Compute the SHA-256 of `token` and compare it to a stored `sha256:<hex>`
/// digest. Comparing pre-image-resistant digests, so a timing leak cannot
/// reveal the key. A non-`sha256:` stored value never matches here.
pub fn sha256_token_matches(stored: &str, token: &str) -> bool {
	let Some(expected_hex) = stored.strip_prefix("sha256:") else {
		return false;
	};
	let digest = ring::digest::digest(&ring::digest::SHA256, token.as_bytes());
	let actual_hex = digest
		.as_ref()
		.iter()
		.fold(String::with_capacity(64), |mut s, b| {
			use std::fmt::Write;
			write!(s, "{b:02x}").ok();
			s
		});
	crate::util::constant_time::eq(
		expected_hex.to_ascii_lowercase().as_bytes(),
		actual_hex.as_bytes(),
	)
}

/// The `sha256:<hex>` digest of `token`, for storing a new key.
pub fn sha256_hash(token: &str) -> String {
	let digest = ring::digest::digest(&ring::digest::SHA256, token.as_bytes());
	let hex = digest
		.as_ref()
		.iter()
		.fold(String::with_capacity(64), |mut s, b| {
			use std::fmt::Write;
			write!(s, "{b:02x}").ok();
			s
		});
	format!("sha256:{hex}")
}
