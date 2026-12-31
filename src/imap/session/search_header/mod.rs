//! Header-name SEARCH keys (`FROM`, `TO`, `CC`, `BCC`, `SUBJECT` and
//! `HEADER <name> <value>`), matched against every field with that name.

use crate::util::encoded_word;
use mail_parser::{HeaderForm, HeaderValue, Mailbox};

/// Whether any field named `name` contains `needle` (both lowercased by the
/// parser), without regard to case. An empty needle matches any message that has
/// the field at all, which is how clients test for a header's presence.
///
/// RFC 2047 encoded-words are decoded before comparison, so `Hola` matches a
/// subject stored as `=?UTF-8?B?wqFIb2xhIQ==?=`. Address fields are compared
/// in their parsed form, `Name <local@domain>` per address and
/// `group: members;` per group, so comments and odd spacing inside an address
/// do not hide it from a search for the plain address.
pub(crate) fn header_matches(name: &str, needle: &str, raw: &[u8]) -> bool {
	let text = String::from_utf8_lossy(raw);
	header_values(&text, name).iter().any(|value| {
		if needle.is_empty() {
			return true;
		}
		let haystack = match name {
			"from" | "to" | "cc" | "bcc" => Some(addresses_text(value)).filter(|t| !t.is_empty()),
			_ => None,
		}
		.unwrap_or_else(|| encoded_word::decode(value));
		haystack.to_lowercase().contains(needle)
	})
}

/// The address form of every From, To, Cc and Bcc field, as
/// [`header_matches`] compares it, for the text the search index holds.
pub(crate) fn address_readings(raw: &[u8]) -> Vec<String> {
	let text = String::from_utf8_lossy(raw);
	["from", "to", "cc", "bcc"]
		.into_iter()
		.flat_map(|name| header_values(&text, name))
		.map(|value| addresses_text(&value))
		.filter(|reading| !reading.is_empty())
		.collect()
}

/// Every field named `name` (ASCII case-insensitive) in the header block,
/// in order, each with its continuation lines unfolded.
fn header_values(message: &str, name: &str) -> Vec<String> {
	let mut values: Vec<String> = Vec::new();
	let mut in_field = false;
	for line in message.lines() {
		if line.is_empty() {
			break;
		}
		if line.starts_with([' ', '\t']) {
			if in_field && let Some(value) = values.last_mut() {
				value.push(' ');
				value.push_str(line.trim());
			}
			continue;
		}
		in_field = false;
		if let Some((key, value)) = line.split_once(':')
			&& key.trim().eq_ignore_ascii_case(name)
		{
			values.push(value.trim().to_string());
			in_field = true;
		}
	}
	values
}

/// An address field rendered as Dovecot's search compares it: each address
/// as `Name <local@domain>` or bare `local@domain`, each group as
/// `name: members;`, joined by `, `. Empty when nothing parses.
fn addresses_text(value: &str) -> String {
	let input = format!("{value}\r\n");
	let mut parts = Vec::new();
	let parsed = HeaderForm::Addresses.parse(input.as_bytes());
	if let HeaderValue::Address(list) = parsed.value() {
		for (name, members) in list.groups() {
			let members: Vec<String> = members.map(address_text).collect();
			match name {
				Some(name) => parts.push(format!("{name}: {};", members.join(", "))),
				None => parts.extend(members),
			}
		}
	}
	parts.join(", ")
}

fn address_text(addr: Mailbox<'_>) -> String {
	match (addr.name(), addr.address()) {
		(Some(name), Some(address)) => format!("{name} <{address}>"),
		(None, Some(address)) => address.to_string(),
		(Some(name), None) => name.to_string(),
		(None, None) => String::new(),
	}
}

#[cfg(test)]
mod tests;
