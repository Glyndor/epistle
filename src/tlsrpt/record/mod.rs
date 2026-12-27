//! TLS-RPT record parsing (RFC 8460 section 3).

/// Most distinct report URIs one record may name (see [`Record::rua`]).
pub const MAX_RUA: usize = 5;

/// A parsed `_smtp._tls` TLS-RPT policy record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
	/// Report recipients parsed from `rua=` (RFC 8460 §3).
	/// Each element is a `mailto:` or `https:` URI; other schemes are
	/// dropped. A URI repeated is kept once, and at most `MAX_RUA` are
	/// kept, in the order of the record. A record with no valid URI is
	/// malformed, so this is never empty in an `Ok` result.
	pub rua: Vec<String>,
}

/// Parse a `v=TLSRPTv1` TXT record. Returns `None` for records that are not
/// TLS-RPT at all; `Err` for TLS-RPT records that are malformed (no usable
/// `rua=`). Mirrors the shape of `dmarc::record::parse`.
pub fn parse(text: &str) -> Option<Result<Record, ()>> {
	let mut tags = text.split(';').map(str::trim);
	// v=TLSRPTv1 must be the first tag (RFC 8460 §3).
	if tags.next() != Some("v=TLSRPTv1") {
		return None;
	}

	let mut rua: Option<Vec<String>> = None;

	for tag in tags {
		if tag.is_empty() {
			continue;
		}
		let Some((name, value)) = tag.split_once('=') else {
			return Some(Err(()));
		};
		// Only rua= is defined; unknown tags are ignored (RFC 8460 §3).
		if name.trim() == "rua" {
			rua = Some(parse_rua_list(value.trim()));
		}
	}

	// rua= is required and must yield at least one usable URI.
	match rua {
		Some(uris) if !uris.is_empty() => Some(Ok(Record { rua: uris })),
		_ => Some(Err(())),
	}
}

/// Parse the `rua=` value into a list of report URIs, keeping only the
/// `mailto:` and `https:` schemes defined by RFC 8460 §3. Blank entries and
/// unsupported schemes are dropped. A URI already listed is dropped too, and
/// the list stops at [`MAX_RUA`] distinct URIs: each one gets a report every
/// day, so the number is bounded here, where every caller gets the record
/// from.
fn parse_rua_list(value: &str) -> Vec<String> {
	let mut seen = std::collections::HashSet::new();
	value
		.split(',')
		.map(str::trim)
		.filter(|uri| {
			let lower = uri.to_ascii_lowercase();
			lower.starts_with("mailto:") || lower.starts_with("https:")
		})
		.filter(|uri| seen.insert(duplicate_key(uri)))
		.take(MAX_RUA)
		.map(str::to_string)
		.collect()
}

/// The form in which two report URIs are compared. The scheme and the host
/// are lower-cased, because they are case-insensitive (RFC 3986 section
/// 6.2.2.1); the host of an https URI is the authority after its userinfo,
/// and the domain of a mailto address is the part after its last `@`.
/// Everything else is kept as written: the userinfo, the path and the query
/// of an https URI, and the local part of a mailto address (RFC 5321 section
/// 2.4 leaves that to the receiving host).
fn duplicate_key(uri: &str) -> String {
	let Some(colon) = uri.find(':') else {
		return uri.to_string();
	};
	let rest = &uri[colon + 1..];
	let (start, end) = if uri[..colon].eq_ignore_ascii_case("mailto") {
		let end = rest.find('?').unwrap_or(rest.len());
		(rest[..end].rfind('@').map_or(end, |at| at + 1), end)
	} else {
		let authority = rest.strip_prefix("//").unwrap_or(rest);
		let start = rest.len() - authority.len();
		let length = authority.find(['/', '?', '#']).unwrap_or(authority.len());
		// The userinfo before the last `@` of the authority is case-sensitive
		// (RFC 3986 section 3.2.1): only the host after it is lower-cased.
		let host = authority[..length].rfind('@').map_or(0, |at| at + 1);
		(start + host, start + length)
	};
	let base = colon + 1;
	format!(
		"{}{}{}{}",
		uri[..colon].to_ascii_lowercase(),
		&uri[colon..base + start],
		uri[base + start..base + end].to_ascii_lowercase(),
		&uri[base + end..]
	)
}

#[cfg(test)]
mod tests;
