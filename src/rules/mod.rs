//! Delivery rulesets: route or flag inbound mail by sender or header.
//!
//! Each rule states optional conditions (sender domain, a header substring)
//! and an action (mark junk, and/or file into a mailbox). The first rule whose
//! conditions all match wins. Matching is pure so it is fully unit-testable.

use serde::Deserialize;

/// One delivery rule. Conditions are ANDed; an absent condition always matches.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Rule {
	/// Match when the sender domain equals this (case-insensitive). A rule with
	/// `mailbox`, or without `junk`, matches only a verified sender
	/// (`sender_verified`). A junk rule with no `mailbox` also matches the
	/// claimed domain: filing as junk needs no proof.
	pub sender_domain: Option<String>,
	/// Header name whose value must contain `header_contains`.
	pub header: Option<String>,
	/// Substring required in `header`'s value (case-insensitive).
	pub header_contains: Option<String>,
	/// Mark the message as junk.
	#[serde(default)]
	pub junk: bool,
	/// File the message into this mailbox instead of INBOX.
	pub mailbox: Option<String>,
}

impl Rule {
	/// Whether the sender domain condition needs the sender to be verified.
	/// Filing into a mailbox does; a junk-only rule does not.
	fn needs_verified_sender(&self) -> bool {
		self.mailbox.is_some() || !self.junk
	}

	fn matches(&self, raw: &[u8], sender_domain: Option<&str>, sender_verified: bool) -> bool {
		if let Some(want) = &self.sender_domain {
			if self.needs_verified_sender() && !sender_verified {
				return false;
			}
			match sender_domain {
				Some(got) if got.eq_ignore_ascii_case(want) => {}
				_ => return false,
			}
		}
		if let (Some(name), Some(needle)) = (&self.header, &self.header_contains) {
			match header_value(raw, name) {
				Some(value)
					if value
						.to_ascii_lowercase()
						.contains(&needle.to_ascii_lowercase()) => {}
				_ => return false,
			}
		}
		// A rule with no conditions at all would match everything; require at
		// least one condition to have been specified.
		self.sender_domain.is_some() || (self.header.is_some() && self.header_contains.is_some())
	}
}

/// The first rule whose conditions all match `message`, if any. `sender_verified`
/// says whether the server verified the envelope sender of this message.
pub fn evaluate<'a>(
	rules: &'a [Rule],
	raw: &[u8],
	sender_domain: Option<&str>,
	sender_verified: bool,
) -> Option<&'a Rule> {
	rules
		.iter()
		.find(|rule| rule.matches(raw, sender_domain, sender_verified))
}

/// Most of the header block that header matching reads.
const HEADER_BLOCK_CAP: usize = 1 << 20;
/// Most of a field's unfolded value that header matching keeps.
const HEADER_VALUE_CAP: usize = 64 << 10;

/// The value of the first header named `name` (case-insensitive), unfolded to
/// a single line. Reads at most the first 1 MiB of the header block and stops
/// at the first empty line (CRLF or LF alone). Only the matching field is
/// decoded, lossily, so a field that is not UTF-8 does not hide the others.
fn header_value(raw: &[u8], name: &str) -> Option<String> {
	let block = &raw[..raw.len().min(HEADER_BLOCK_CAP)];
	let mut lines = block.split_inclusive(|&b| b == b'\n').peekable();
	while let Some(line) = lines.next() {
		let line = strip_eol(line);
		if line.is_empty() {
			return None;
		}
		let Some(colon) = line.iter().position(|&b| b == b':') else {
			continue;
		};
		if !line[..colon].eq_ignore_ascii_case(name.as_bytes()) {
			continue;
		}
		let mut value = line[colon + 1..].trim_ascii().to_vec();
		// Absorb folded continuation lines (start with space/tab).
		while let Some(&next) = lines.peek() {
			let next = strip_eol(next);
			if !matches!(next.first(), Some(b' ' | b'\t')) || value.len() >= HEADER_VALUE_CAP {
				break;
			}
			value.push(b' ');
			value.extend_from_slice(next.trim_ascii());
			lines.next();
		}
		value.truncate(HEADER_VALUE_CAP);
		let mut text = String::from_utf8_lossy(&value).into_owned();
		let mut end = text.len().min(HEADER_VALUE_CAP);
		while !text.is_char_boundary(end) {
			end -= 1;
		}
		text.truncate(end);
		return Some(text);
	}
	None
}

/// `line` without its line ending: a trailing LF, and the CR before it if any.
/// A line with no LF keeps its bytes.
fn strip_eol(line: &[u8]) -> &[u8] {
	match line.strip_suffix(b"\n") {
		Some(rest) => rest.strip_suffix(b"\r").unwrap_or(rest),
		None => line,
	}
}

#[cfg(test)]
mod tests;
