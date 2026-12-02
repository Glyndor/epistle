//! Values the report XML may carry, held to the enumerations of the
//! RFC 7489 appendix C schema.
//!
//! The delivery journal stores free keywords (`none` for "no DKIM
//! signature", `softfail`, ...), and a receiver validating against the schema
//! refuses a report whose element holds a word outside its enumeration
//! (Cloudflare answers `555 5.7.1 report_parse_error:schema_validation_failed`).
//! Each helper maps a journal value onto the nearest legal one.

/// `DispositionType`: `none`, `quarantine` or `reject`.
pub(super) fn disposition(value: &str) -> &'static str {
	match value.trim().to_ascii_lowercase().as_str() {
		"quarantine" => "quarantine",
		"reject" => "reject",
		_ => "none",
	}
}

/// `DMARCResultType` of `<policy_evaluated>`: only `pass` or `fail`. Anything
/// that is not a pass (no signature, softfail, an error) did not align.
pub(super) fn evaluated(value: &str) -> &'static str {
	if value.trim().eq_ignore_ascii_case("pass") {
		"pass"
	} else {
		"fail"
	}
}

/// `SPFResultType` of `<auth_results><spf>`.
pub(super) fn spf_result(value: &str) -> &'static str {
	match value.trim().to_ascii_lowercase().as_str() {
		"neutral" => "neutral",
		"pass" => "pass",
		"fail" => "fail",
		"softfail" => "softfail",
		"temperror" => "temperror",
		"permerror" => "permerror",
		_ => "none",
	}
}

/// `DKIMResultType` of `<auth_results><dkim>`.
pub(super) fn dkim_result(value: &str) -> &'static str {
	match value.trim().to_ascii_lowercase().as_str() {
		"pass" => "pass",
		"fail" => "fail",
		"policy" => "policy",
		"neutral" => "neutral",
		"temperror" => "temperror",
		"permerror" => "permerror",
		_ => "none",
	}
}

/// `pct` is an integer from 0 to 100.
pub(super) fn pct(value: u8) -> u8 {
	value.min(100)
}

/// Escape `&`, `<`, `>`, `"`, `'` for XML text content, and drop the
/// characters XML 1.0 cannot carry at all (control characters other than
/// tab, newline and carriage return, and U+FFFE/U+FFFF), which no escape can
/// make valid.
pub(super) fn xml_escape(s: &str) -> String {
	let mut out = String::with_capacity(s.len());
	for c in s.chars() {
		match c {
			'&' => out.push_str("&amp;"),
			'<' => out.push_str("&lt;"),
			'>' => out.push_str("&gt;"),
			'"' => out.push_str("&quot;"),
			'\'' => out.push_str("&apos;"),
			'\t' | '\n' | '\r' => out.push(c),
			c if (c as u32) < 0x20 || c == '\u{FFFE}' || c == '\u{FFFF}' => {}
			c => out.push(c),
		}
	}
	out
}
