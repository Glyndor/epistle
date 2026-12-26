//! SEARCH TEXT and BODY match decoded MIME text as well as the stored form,
//! which keeps attachment names and part headers searchable too.

use crate::util::{encoded_word, header_block};
use mail_parser::MessageParser;

const MAX_MIME_DEPTH: usize = 64;

/// Returns searchable text in this order: decoded headers, stored headers,
/// a blank line, decoded text parts, then the stored body. The first blank
/// line always ends the headers because BODY splits there.
pub(super) fn searchable(raw: &[u8]) -> String {
	let (header, _) = header_block::split_at_blank_line(raw);
	let lower_ascii = String::from_utf8_lossy(raw).to_ascii_lowercase();
	let needs_decoding = std::str::from_utf8(raw).is_err()
		|| ["content-transfer-encoding", "charset=", "=?"]
			.iter()
			.any(|marker| lower_ascii.contains(marker));
	let mut result = String::new();

	if needs_decoding && String::from_utf8_lossy(header).contains("=?") {
		let header_text = String::from_utf8_lossy(header);
		let mut field = String::new();
		for line in header_text.lines() {
			if line.starts_with([' ', '\t']) {
				if !field.is_empty() {
					field.push(' ');
					field.push_str(line.trim());
				}
			} else {
				if !field.is_empty() {
					push_decoded_field(&mut result, &field);
				}
				field.clear();
				field.push_str(line);
			}
		}
		if !field.is_empty() {
			push_decoded_field(&mut result, &field);
		}
	}

	result.push_str(&String::from_utf8_lossy(header));
	result.push_str("\r\n\r\n");

	if needs_decoding
		&& let Some(message) = MessageParser::default()
			.max_depth(2 * MAX_MIME_DEPTH + 2)
			.max_parts(crate::util::mail_parser::MAX_PARTS)
			.parse(raw)
	{
		for part in message.parts() {
			if let Some(text) = part.text() {
				result.push_str(&text);
				result.push('\n');
			}
		}
	}

	let (_, body) = header_block::split_at_blank_line(raw);
	result.push_str(&String::from_utf8_lossy(body));
	result.to_lowercase()
}

fn push_decoded_field(result: &mut String, field: &str) {
	let decoded = encoded_word::decode(field);
	result.push_str(&decoded.replace(['\r', '\n'], " "));
	result.push_str("\r\n");
}
