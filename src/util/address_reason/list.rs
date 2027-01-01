//! The addresses of a recipient list that do not parse, written into a
//! refusal a client can read.
//!
//! The REST send route and the JMAP submission both refuse a malformed
//! recipient before anything is reserved, charged, held or stored, and both
//! name the refused addresses through this type. The list is bounded, so a
//! request with thousands of bad addresses does not come back as a page of
//! text.

use std::collections::HashSet;

use crate::smtp::address::Address;

/// How many refused addresses a refusal names; the rest are only counted.
pub const NAMED: usize = 10;

/// How many characters of one refused address a refusal keeps before it is
/// cut with an ellipsis.
pub const CHARS: usize = 320;

/// The refused addresses of a list: up to [`NAMED`] of them as the client
/// wrote them, each cut to [`CHARS`] characters, and how many more there were.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Malformed {
	named: Vec<String>,
	more: usize,
	/// Why the one address is refused, kept only when the list holds exactly
	/// one refused address.
	reason: Option<String>,
}

impl Malformed {
	/// The addresses of `addresses` that [`Address::parse`] refuses, each
	/// once, in the order the client sent them. Each is checked as the routes
	/// check it: trimmed and lowercased first. `None` when every address parses.
	pub fn of<'a>(addresses: impl IntoIterator<Item = &'a str>) -> Option<Self> {
		let mut seen = HashSet::new();
		let mut named = Vec::new();
		let mut more = 0;
		let mut first_reason = None;
		for raw in addresses {
			let normalized = crate::util::address::normalize(raw);
			let parsed = Address::parse(&normalized).is_ok();
			if parsed || !seen.insert(raw) {
				continue;
			}
			if named.is_empty() {
				first_reason = super::parse(&normalized).err();
			}
			if named.len() < NAMED {
				named.push(cut(raw));
			} else {
				more += 1;
			}
		}
		if named.is_empty() {
			return None;
		}
		let reason = (named.len() == 1 && more == 0)
			.then_some(first_reason)
			.flatten();
		Some(Self {
			named,
			more,
			reason,
		})
	}

	/// The named addresses, as the client wrote them and cut to [`CHARS`].
	pub fn named(&self) -> &[String] {
		&self.named
	}

	/// Whether the list names more than one address, counting the uncounted.
	pub fn is_plural(&self) -> bool {
		self.named.len() + self.more > 1
	}

	/// The addresses on one line: each written the way the API writes client
	/// text (control characters escaped, so a line break stays one line),
	/// joined with commas, and `and N more` when some were not named.
	pub fn line(&self) -> String {
		if let (Some(reason), [address]) = (&self.reason, self.named.as_slice()) {
			return format!("{}: {reason}", escape(address));
		}
		let mut out = self
			.named
			.iter()
			.map(|address| escape(address))
			.collect::<Vec<_>>()
			.join(", ");
		if self.more > 0 {
			out.push_str(&format!(" and {} more", self.more));
		}
		out
	}
}

/// `value` cut to [`CHARS`] characters, marked with an ellipsis when cut.
fn cut(value: &str) -> String {
	if value.chars().count() <= CHARS {
		return value.to_string();
	}
	let mut out: String = value.chars().take(CHARS).collect();
	out.push('\u{2026}');
	out
}

/// `value` as `{:?}` writes it, without the quotes: control, bidirectional and
/// invisible characters become escapes. No cut: the caller bounds the value.
pub fn escape(value: &str) -> String {
	let quoted = format!("{value:?}");
	quoted[1..quoted.len() - 1].to_string()
}

#[cfg(test)]
mod tests {
	use super::*;

	fn malformed(list: &[&str]) -> Option<Malformed> {
		Malformed::of(list.iter().copied())
	}

	#[test]
	fn a_padded_address_with_upper_case_is_not_malformed() {
		assert_eq!(malformed(&["  Alice@Example.ORG "]), None);
	}

	#[test]
	fn an_address_of_320_characters_is_named_whole_and_one_of_321_is_cut() {
		let whole = "a".repeat(320);
		let named = malformed(&[&whole]).expect("malformed");
		assert_eq!(named.named().len(), 1);
		assert_eq!(named.named()[0], whole);

		let longer = "a".repeat(321);
		let cut = malformed(&[&longer]).expect("malformed");
		assert_eq!(cut.named()[0], format!("{}\u{2026}", "a".repeat(320)));
	}

	#[test]
	fn the_same_bad_address_in_to_cc_and_bcc_is_named_once_in_the_singular() {
		let m = malformed(&["bad@@example.org", "bad@@example.org", "bad@@example.org"])
			.expect("malformed");
		assert_eq!(m.named().len(), 1);
		assert!(!m.is_plural());
		assert_eq!(
			m.line(),
			format!(
				"bad@@example.org: {}",
				crate::util::address_reason::reason("bad@@example.org")
			)
		);
	}

	#[test]
	fn a_single_bad_address_is_named_with_its_reason() {
		let m = malformed(&["a..b@elsewhere.example"]).expect("malformed");
		assert_eq!(
			m.line(),
			"a..b@elsewhere.example: consecutive dots in the local part"
		);
	}

	#[test]
	fn eleven_distinct_bad_addresses_name_ten_and_count_one_more() {
		let list: Vec<String> = (1..=11).map(|i| format!("bad{i}")).collect();
		let m = Malformed::of(list.iter().map(String::as_str)).expect("malformed");
		assert_eq!(m.named().len(), 10);
		assert!(m.is_plural());
		assert!(m.line().ends_with(" and 1 more"), "{}", m.line());
	}

	#[test]
	fn a_bidi_override_and_a_newline_are_written_as_escapes() {
		let m = malformed(&["a\u{202e}b", "x\ny"]).expect("malformed");
		let line = m.line();
		assert!(line.contains("\\u{202e}"), "{line}");
		assert!(line.contains("x\\ny"), "{line}");
		assert!(!line.contains('\u{202e}') && !line.contains('\n'), "{line}");
	}
}
