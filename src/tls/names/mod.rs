//! The names a certificate answers for.

/// Whether the certificate name `pattern` covers `host` (RFC 6125: a wildcard
/// stands for exactly one leftmost label).
pub(crate) fn covers(pattern: &str, host: &str) -> bool {
	if pattern.eq_ignore_ascii_case(host) {
		return true;
	}
	match (pattern.strip_prefix("*."), host.split_once('.')) {
		(Some(suffix), Some((label, rest))) => {
			!label.is_empty() && suffix.eq_ignore_ascii_case(rest)
		}
		_ => false,
	}
}
