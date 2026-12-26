//! The `Authentication-Results` header and the domain SPF is checked for.

/// The domain SPF evaluates: the MAIL FROM domain, or the HELO domain for
/// the null reverse-path (RFC 7208 section 2.4).
pub(crate) fn spf_domain(reverse_path: &str, helo: Option<&str>) -> Option<String> {
	if reverse_path.is_empty() {
		return helo.map(|h| h.to_string());
	}
	reverse_path
		.rsplit_once('@')
		.map(|(_, domain)| domain.to_ascii_lowercase())
}

/// Whether a HELO or EHLO argument may be written into a trace field: a host
/// name of letters, digits, hyphens, underscores and dots, at most 255 bytes,
/// or a bracketed address literal. Anything else, such as a `;` or a `(`, is
/// left out of the headers, which then say `unknown`.
pub(crate) fn is_helo_identity(name: &str) -> bool {
	if name.len() > 255 {
		return false;
	}
	if let Some(literal) = name
		.strip_prefix('[')
		.and_then(|rest| rest.strip_suffix(']'))
	{
		return !literal.is_empty()
			&& literal
				.bytes()
				.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b':'));
	}
	!name.is_empty()
		&& name
			.bytes()
			.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

/// Build a folded `Authentication-Results` header (RFC 8601 §2.2).
/// Each method result is placed on a separate folded continuation line.
pub(crate) fn format_auth_results(hostname: &str, methods: &[String]) -> String {
	let mut out = format!("Authentication-Results: {hostname}");
	for method in methods {
		out.push_str(";\r\n\t");
		out.push_str(method);
	}
	out.push_str("\r\n");
	out
}
