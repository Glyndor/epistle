//! What one MIME header block declares, read the way the most permissive
//! mail client would read it.
//!
//! Clients disagree on duplicated headers and on which of several names to
//! show, and an attacker can aim the scanner at one reading while the
//! recipient's client uses another. So every candidate name is kept (both
//! `filename` and `name`, from every copy of the header, RFC 2231 and
//! RFC 2047 decoded by mail-parser), and anything two readers could see
//! differently marks the part ambiguous.

use std::collections::HashSet;

use mail_parser::{ContentType, HeaderName, MessageParser};

/// The most distinct `Content-Type` parameters one block keeps. Past it the
/// block is ambiguous, so it is scanned as the rest of the walk scans what
/// it cannot trust, and the de-duplication stays linear in the block.
const MAX_PARAMS: usize = 256;

/// RFC 2046 section 5.1.1 caps a boundary at 70 characters. Clients accept
/// longer ones, so the walk does too, and marks the part ambiguous.
const RFC_BOUNDARY_LEN: usize = 70;

/// A boundary longer than a line could never be matched; past this the
/// declaration is ignored, and the part is ambiguous.
const MAX_BOUNDARY_LEN: usize = 998;

/// How a part's body is encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
	/// 7bit, 8bit, binary or no header.
	Identity,
	/// Base64.
	Base64,
	/// Quoted-printable.
	QuotedPrintable,
	/// uuencode (`x-uuencode`, `uuencode`, `x-uue`).
	Uuencode,
}

/// What one header block declares.
#[derive(Debug)]
pub struct PartHeader {
	/// Every distinct candidate file name, in header order.
	pub names: Vec<String>,
	/// The declared `type/subtype`, lower case; `text/plain` when absent.
	/// The walk follows this one, the first, as clients do.
	pub declared_type: String,
	/// Every declared `type/subtype`, from every copy of the header, for
	/// the rules: any of them may be the one a client believes.
	pub declared_types: Vec<String>,
	/// The part is an attachment rather than message text.
	pub attachment: bool,
	/// The body's transfer encoding: the first one declared, as clients do.
	pub encoding: Encoding,
	/// The encodings the other copies of the header declare, when they
	/// differ from [`PartHeader::encoding`]: a client may use any of them.
	pub other_encodings: Vec<Encoding>,
	/// The charsets every `Content-Type` declares, lower case, distinct.
	pub charsets: Vec<String>,
	/// Every parameter every `Content-Type` declares, the name lower case
	/// and the value as it is declared, the first of each name only.
	pub content_type_params: Vec<(String, String)>,
	/// The multipart boundary, when the part is a usable multipart.
	pub boundary: Option<Vec<u8>>,
	/// Two readers could see this part differently.
	pub ambiguous: bool,
}

/// Parse one header block with mail-parser.
pub fn parse(block: &[u8]) -> PartHeader {
	let mut block = block.to_vec();
	block.extend_from_slice(b"\r\n");
	let parsed = MessageParser::new().parse_headers(&block);
	let headers = parsed
		.as_ref()
		.into_iter()
		.flat_map(|message| message.headers());
	let mut types: Vec<ContentType<'_>> = Vec::new();
	let mut dispositions: Vec<ContentType<'_>> = Vec::new();
	let mut encodings: Vec<String> = Vec::new();
	// A Content-Type mail-parser could not read as a type: clients fall
	// back to text or to an opaque file, so the part is scanned as a file.
	let mut unparsed_type = false;
	for header in headers {
		match header.name() {
			HeaderName::ContentType => match header.value().as_content_type() {
				Some(ct) => types.push(ct),
				None => unparsed_type = true,
			},
			HeaderName::ContentDisposition => dispositions.extend(header.value().as_content_type()),
			HeaderName::ContentTransferEncoding => encodings.extend(
				header
					.value()
					.as_text()
					.map(|value| value.trim().to_ascii_lowercase()),
			),
			_ => {}
		}
	}
	// A block mail-parser cannot read at all is scanned as an opaque
	// attachment rather than skipped as text.
	// 1.0 can return Some with zero fields when the appended blank line
	// follows non-header garbage. That is still an unreadable input block.
	let unreadable = parsed
		.as_ref()
		.is_none_or(|message| message.headers().is_empty())
		&& block.iter().any(|byte| !byte.is_ascii_whitespace());
	let mut ambiguous = unreadable
		|| unparsed_type
		|| types.len() > 1
		|| dispositions.len() > 1
		|| encodings.len() > 1;

	let type_name = |ct: &ContentType<'_>| {
		match ct.subtype() {
			Some(subtype) => format!("{}/{}", ct.ctype(), subtype),
			None => ct.ctype().to_string(),
		}
		.to_ascii_lowercase()
	};
	let mut declared_types: Vec<String> = Vec::new();
	let mut seen_types: HashSet<String> = HashSet::new();
	for name in types.iter().map(type_name) {
		if seen_types.insert(name.clone()) {
			declared_types.push(name);
		}
	}
	let declared_type = declared_types
		.first()
		.cloned()
		.unwrap_or_else(|| "text/plain".to_string());

	let mut names: Vec<String> = Vec::new();
	let mut seen_names: HashSet<&str> = HashSet::new();
	for (params, keys) in [
		(&dispositions, &["filename", "name"][..]),
		(&types, &["name", "filename"][..]),
	] {
		for ct in params.iter() {
			for (name, value) in ct.attributes() {
				let key = name.trim_end_matches('*');
				if keys.iter().any(|wanted| key.eq_ignore_ascii_case(wanted))
					&& !value.is_empty()
					&& seen_names.insert(value)
				{
					names.push(value.to_string());
				}
			}
		}
	}
	ambiguous |= names_disagree(&names);

	// `Base64 `, `"base64"` and `base64; x=y` all reach some client as
	// base64; anything past case and outer whitespace is flagged.
	let encoding_token = |value: &str| {
		value
			.trim_matches('"')
			.split(|c: char| c == ';' || c.is_whitespace())
			.next()
			.unwrap_or("")
			.to_string()
	};
	let named = |token: &str| match token {
		"" | "7bit" | "8bit" | "binary" => Some(Encoding::Identity),
		"base64" => Some(Encoding::Base64),
		"quoted-printable" => Some(Encoding::QuotedPrintable),
		"x-uuencode" | "uuencode" | "x-uue" => Some(Encoding::Uuencode),
		_ => None,
	};
	let first = encodings.first().map(|value| {
		let token = encoding_token(value);
		ambiguous |= token != *value;
		token
	});
	let encoding = match first.as_deref() {
		None => Encoding::Identity,
		Some(token) => named(token).unwrap_or_else(|| {
			// An encoding nobody can name is read as-is, and flagged.
			ambiguous = true;
			Encoding::Identity
		}),
	};
	let mut other_encodings: Vec<Encoding> = Vec::new();
	for value in encodings.iter().skip(1) {
		if let Some(other) = named(&encoding_token(value))
			&& other != encoding
			&& !other_encodings.contains(&other)
		{
			other_encodings.push(other);
		}
	}

	// Every `charset` of every `Content-Type`, each once. mail-parser decodes
	// the single-part extended form `charset*=name''text` with the charset it
	// names and keeps neither, so those names are read from the block.
	let mut charsets: Vec<String> = Vec::new();
	let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
	let from_attributes = types
		.iter()
		.flat_map(|ct| ct.attributes())
		.filter(|(name, _)| name.trim_end_matches('*').eq_ignore_ascii_case("charset"))
		.map(|(_, value)| value.to_ascii_lowercase());
	for name in from_attributes.chain(extended_charsets(&block)) {
		let name = name.trim().to_string();
		if crate::util::mail_parser::is_charset_label(&name) && seen.insert(name.clone()) {
			charsets.push(name);
		}
	}
	// Every parameter of every `Content-Type`, the first of each name: the
	// readers follow the first declaration, as clients do.
	let mut content_type_params: Vec<(String, String)> = Vec::new();
	let mut param_names: HashSet<String> = HashSet::new();
	for (name, value) in types.iter().flat_map(|ct| ct.attributes()) {
		let name = name.trim_end_matches('*').to_ascii_lowercase();
		if param_names.contains(&name) {
			continue;
		}
		if content_type_params.len() == MAX_PARAMS {
			ambiguous = true;
			break;
		}
		param_names.insert(name.clone());
		content_type_params.push((name, value.to_string()));
	}

	let multipart = declared_type.starts_with("multipart/");
	let boundary = types
		.first()
		.filter(|_| multipart)
		.and_then(|ct| ct.attribute("boundary"))
		.filter(|value| !value.is_empty() && value.len() <= MAX_BOUNDARY_LEN)
		.map(|value| value.as_bytes().to_vec());
	if multipart && boundary.as_ref().is_none_or(|b| b.len() > RFC_BOUNDARY_LEN) {
		ambiguous = true;
	}
	if multipart
		&& types
			.iter()
			.filter_map(|ct| ct.attribute("boundary"))
			.count()
			> 1
	{
		ambiguous = true;
	}

	let disposition_attachment = dispositions
		.iter()
		.any(|cd| cd.ctype().eq_ignore_ascii_case("attachment"));
	// A multipart nobody can split is scanned as one opaque attachment.
	let attachment = unreadable
		|| unparsed_type
		|| !names.is_empty()
		|| disposition_attachment
		|| declared_types
			.iter()
			.any(|kind| !(kind.starts_with("text/") || kind.starts_with("multipart/")))
		|| (multipart && boundary.is_none());
	PartHeader {
		names,
		declared_type,
		declared_types,
		attachment,
		encoding,
		other_encodings,
		charsets,
		content_type_params,
		boundary,
		ambiguous,
	}
}

impl PartHeader {
	/// Whether a client could show this part as text, or open it as a message
	/// that holds some: a part that is not an attachment, a text part, a
	/// message or a multipart, a part with no type declared (RFC 2045 makes it
	/// `text/plain`), or a part whose headers two readers take differently.
	pub fn could_be_text(&self) -> bool {
		!self.attachment
			|| self.ambiguous
			|| self.declared_types.is_empty()
			|| self.declared_types.iter().any(|kind| {
				["text/", "message/", "multipart/"]
					.iter()
					.any(|prefix| kind.starts_with(prefix))
			})
	}
}

/// The names in `charset*=name''...` and `charset*0*=name''...` of a header block,
/// lower case.
fn extended_charsets(block: &[u8]) -> Vec<String> {
	const KEY: &[u8] = b"charset*";
	let mut found = Vec::new();
	let mut at = 0;
	while at + KEY.len() <= block.len() {
		if !block[at..at + KEY.len()].eq_ignore_ascii_case(KEY) {
			at += 1;
			continue;
		}
		let mut rest = &block[at + KEY.len()..];
		while let [b'0'..=b'9' | b'*', tail @ ..] = rest {
			rest = tail;
		}
		if let [b'=', tail @ ..] = rest {
			let name: Vec<u8> = tail
				.iter()
				.copied()
				.skip_while(|byte| matches!(byte, b'"' | b' '))
				.take_while(|byte| !matches!(byte, b'\'' | b'"' | b';' | b' ' | b'\r' | b'\n'))
				.take(64)
				.collect();
			if let Ok(name) = String::from_utf8(name) {
				found.push(name.to_ascii_lowercase());
			}
		}
		at += KEY.len();
	}
	found
}

/// Candidate names whose extensions differ: one client may show `a.pdf`
/// and save `a.exe`.
fn names_disagree(names: &[String]) -> bool {
	let extension = |name: &str| {
		name.trim_end_matches(|c: char| c == '.' || c.is_whitespace())
			.rsplit_once('.')
			.map(|(_, ext)| ext.trim().to_lowercase())
	};
	names
		.windows(2)
		.any(|pair| extension(&pair[0]) != extension(&pair[1]))
}

#[cfg(test)]
mod tests;
