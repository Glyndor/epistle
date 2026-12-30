//! The RFC5322.From field of a message, read once and the same way for
//! every consumer: the DMARC Author Domain (RFC 7489 section 6.6.1), the
//! send-as check on an authenticated submission, and the DKIM signer.
//!
//! A field name is matched the way the DKIM signer and verifier match it:
//! case-insensitively, with whitespace before the colon allowed (the
//! obsolete `From :` form of RFC 5322 section 4.5.4). Reading it more
//! strictly here than there would let a second, unnoticed From field ride
//! along under a signature or a DMARC pass.

use std::collections::HashSet;

use mail_parser::{HeaderForm, HeaderValue};

/// The most distinct domains of one From that are collected and evaluated:
/// no sane message names that many authors.
const MAX_AUTHOR_DOMAINS: usize = 10;

/// The most distinct addresses the submission checks keep from the fields of
/// one name. Over it the Sender is unreadable. The Author Domain has no such
/// cap: every address is read for its domain.
const MAX_AUTHOR_ADDRESSES: usize = 100;

/// What the From field of a message says about its author.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Author {
	/// No From field, or one without any address in it.
	Missing,
	/// More than one From field (RFC 5322 section 3.6 allows exactly one).
	MultipleFields,
	/// The addresses of the single From field, in order.
	Addresses(Vec<String>),
}

/// The DMARC Author Domain of a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorDomain {
	/// No From field at all.
	Missing,
	/// A From field is there, but no domain can be read from it: no address
	/// in it, an address whose domain is not a domain name, an address with a
	/// byte that is not UTF-8.
	/// The message is not refused on that account; it takes the path of a
	/// quarantine policy.
	Unreadable,
	/// Several distinct domains, in one field or in several. Each one's policy
	/// is evaluated and the strictest of those that fail is applied.
	Multiple(Vec<String>),
	/// More than `MAX_AUTHOR_DOMAINS` distinct domains; these are the first
	/// ones. A reject policy among them that fails refuses the message, and
	/// otherwise it takes the path of a quarantine policy.
	TooManyDomains(Vec<String>),
	/// The single domain, as its lowercase A-label.
	One(String),
}

/// The unfolded values of every From field in the header block of `raw`,
/// or `None` when the header block is not UTF-8.
pub fn from_fields(raw: &[u8]) -> Option<Vec<String>> {
	named_fields(raw, "from")
}

/// The unfolded values of every field called `wanted` (any case) in the
/// header block of `raw`, in order, or `None` when the header block is not
/// UTF-8.
fn named_fields(raw: &[u8], wanted: &str) -> Option<Vec<String>> {
	std::str::from_utf8(crate::util::header_block::split_at_blank_line(raw).0).ok()?;
	field_values(raw, wanted)
		.into_iter()
		.map(|value| String::from_utf8(value).ok())
		.collect()
}

/// The unfolded value of every field called `wanted` (any case) in the header
/// block of `raw`, as bytes and in order. Each field stands on its own: a byte
/// that is not UTF-8 in one field does not change the others.
fn field_values(raw: &[u8], wanted: &str) -> Vec<Vec<u8>> {
	let block = crate::util::header_block::split_at_blank_line(raw).0;
	let mut fields: Vec<Vec<u8>> = Vec::new();
	let mut current: Option<Vec<u8>> = None;
	for line in block.split_inclusive(|byte| *byte == b'\n') {
		let (line, had_line_feed) = match line.strip_suffix(b"\n") {
			Some(line) => (line, true),
			None => (line, false),
		};
		let line = if had_line_feed {
			line.strip_suffix(b"\r").unwrap_or(line)
		} else {
			line
		};
		if line.starts_with(b" ") || line.starts_with(b"\t") {
			if let Some(value) = &mut current {
				value.extend_from_slice(line);
			}
			continue;
		}
		if let Some(value) = current.take() {
			fields.push(value);
		}
		if let Some(colon) = line.iter().position(|byte| *byte == b':')
			&& line[..colon]
				.trim_ascii_end()
				.eq_ignore_ascii_case(wanted.as_bytes())
		{
			current = Some(line[colon + 1..].to_vec());
		}
	}
	fields.extend(current);
	fields
}

/// Read the author of `raw` from its From field.
pub fn author(raw: &[u8]) -> Author {
	let Some(fields) = from_fields(raw) else {
		return Author::Missing;
	};
	match fields.as_slice() {
		[] => Author::Missing,
		[value] => {
			let addresses = addresses(value);
			if addresses.is_empty() {
				Author::Missing
			} else {
				Author::Addresses(addresses)
			}
		}
		_ => Author::MultipleFields,
	}
}

/// Every address of every From field of `raw`, in the lowercase form the
/// envelope holds. What a check keyed by sender asks about besides the
/// envelope sender, so a message is held to the lists of each address it
/// claims to come from. Empty when the header block is not UTF-8 or has none.
pub fn all_addresses(raw: &[u8]) -> Vec<String> {
	distinct_addresses(from_fields(raw).unwrap_or_default()).0
}

/// The addresses of the field `values`, in the envelope's form, each once and
/// in order, and whether they are all of them: the reading stops at the first
/// distinct address past `MAX_AUTHOR_ADDRESSES`.
fn distinct_addresses(values: impl IntoIterator<Item = String>) -> (Vec<String>, bool) {
	let mut out: Vec<String> = Vec::new();
	let mut seen: HashSet<String> = HashSet::new();
	for value in values {
		for address in addresses(&value) {
			let address = crate::util::address::normalize(&address);
			if seen.contains(&address) {
				continue;
			}
			if out.len() == MAX_AUTHOR_ADDRESSES {
				return (out, false);
			}
			seen.insert(address.clone());
			out.push(address);
		}
	}
	(out, true)
}

/// Every address of every `Sender` field of `raw`, in the lowercase form the
/// envelope holds, read the way the From field is: all of the fields, not
/// the first, and every address of each. RFC 5322 allows one `Sender`, but a
/// message may carry more, and each is something the message says it was sent
/// by. Empty when the header block is not UTF-8 or has none.
pub fn all_sender_addresses(raw: &[u8]) -> Vec<String> {
	distinct_addresses(named_fields(raw, "sender").unwrap_or_default()).0
}

/// Whether a `Sender` field of `raw` cannot be read: the header block is not
/// UTF-8, a field names no address at all, or the fields list more than
/// `MAX_AUTHOR_ADDRESSES`. A check that goes through the
/// addresses of the fields would pass such a message without having checked
/// anything, so the caller refuses it.
pub fn sender_unreadable(raw: &[u8]) -> bool {
	match named_fields(raw, "sender") {
		None => true,
		Some(fields) => {
			fields.iter().any(|value| addresses(value).is_empty()) || !distinct_addresses(fields).1
		}
	}
}

/// The one address `raw` is written under, or `fallback` when it names none
/// or several. The tenant and the retention of a submission follow it, not
/// the envelope sender, which a caller may choose among the addresses it owns.
pub fn sole_address(raw: &[u8], fallback: &str) -> String {
	match author(raw) {
		Author::Addresses(addresses) if addresses.len() == 1 => {
			crate::util::address::normalize(&addresses[0])
		}
		_ => fallback.to_string(),
	}
}

/// The DMARC Author Domain of `raw`. Every From field is read on its own, as
/// bytes: the domain of each address counts, and one field whose domain cannot
/// be read makes the whole From unreadable.
pub fn author_domain(raw: &[u8]) -> AuthorDomain {
	let fields = field_values(raw, "from");
	if fields.is_empty() {
		return AuthorDomain::Missing;
	}
	let mut domains: Vec<String> = Vec::new();
	let mut count = 0;
	let mut literal = false;
	for field in &fields {
		// A byte that is not UTF-8 becomes U+FFFD. An address holding one is
		// not read at all: the domain behind it cannot be trusted.
		let value = String::from_utf8_lossy(field);
		let addresses = addresses(&value);
		if addresses.is_empty() {
			return AuthorDomain::Unreadable;
		}
		for address in &addresses {
			count += 1;
			if address.contains('\u{FFFD}') {
				return AuthorDomain::Unreadable;
			}
			let Some(domain) = domain_of(address) else {
				if !is_address_literal(address) {
					return AuthorDomain::Unreadable;
				}
				literal = true;
				continue;
			};
			if !domains.contains(&domain) {
				// The first domain past the cap settles the answer, so the
				// addresses after it are not read.
				if domains.len() == MAX_AUTHOR_DOMAINS {
					return AuthorDomain::TooManyDomains(domains);
				}
				domains.push(domain);
			}
		}
	}
	if literal {
		// A literal names no DNS domain. Alone in the message it has no author
		// domain, as the published 0.19.0 read it. Beside another address, or in
		// a second From field, it is never milder than those other domains: their
		// policies apply, and the message is unreadable when there are none.
		if fields.len() == 1 && count == 1 {
			return AuthorDomain::Missing;
		}
		if domains.is_empty() {
			return AuthorDomain::Unreadable;
		}
		return AuthorDomain::Multiple(domains);
	}
	match domains.len() {
		1 => AuthorDomain::One(domains.remove(0)),
		_ => AuthorDomain::Multiple(domains),
	}
}

/// Every address in one From field value, groups flattened.
fn addresses(value: &str) -> Vec<String> {
	let mut input = value.trim().to_string();
	input.push_str("\r\n");
	let parsed = HeaderForm::Addresses.parse(input.as_bytes());
	match parsed.value() {
		HeaderValue::Address(parsed) => parsed
			.mailboxes()
			.filter_map(|addr| addr.address())
			.map(|address| address.trim().to_string())
			.filter(|address| !address.is_empty())
			.collect(),
		_ => Vec::new(),
	}
}

/// Whether the domain of `address` is a domain literal (`a@[192.0.2.1]`).
fn is_address_literal(address: &str) -> bool {
	address
		.rsplit_once('@')
		.is_some_and(|(_, domain)| domain.trim().starts_with('['))
}

/// The domain of `address` in the form every comparison and lookup uses, or
/// `None` when it has none. The value comes from a header, so it is data and
/// is not held to the domain rules: a domain of one label (`localhost`) is kept.
fn domain_of(address: &str) -> Option<String> {
	let (local, domain) = address.rsplit_once('@')?;
	let domain = domain.trim();
	let usable = !local.is_empty()
		&& !domain
			.chars()
			.any(|c| c.is_whitespace() || c.is_control() || "()<>,;:\\\"[]@".contains(c));
	if !usable {
		return None;
	}
	a_label(domain)
}

/// The DNS form of `domain`: one trailing dot dropped, no empty label, and the
/// lowercase A-label of UTS 46. `None` when there is no such form. Alignment,
/// the organisational domain and the DMARC lookup all take their domains from
/// here, so one spelling of a domain is one key everywhere.
pub(crate) fn a_label(domain: &str) -> Option<String> {
	let domain = domain.strip_suffix('.').unwrap_or(domain);
	if domain.is_empty() || domain.split('.').any(str::is_empty) {
		return None;
	}
	idna::domain_to_ascii(domain)
		.ok()
		.map(|ascii| ascii.to_ascii_lowercase())
}

#[cfg(test)]
mod tests;
