//! The two spellings of the address a `mailto` URI names. An alias local part
//! may legally carry `?`, `&`, `%` and `/` (RFC 5321 `sub-addresses`,
//! SMTPUTF8), and each of them means something else inside a URI: left alone
//! they turn `a?b&c%d@example.org` into a query the unsubscribe reader never
//! gets to, and `a/b@example.org` into a path.

use super::*;

#[test]
fn a_local_part_that_carries_uri_characters_is_percent_encoded() {
	// The same address the bulk unsubscribe encodes, so the list block and the
	// bulk block cannot disagree about how an address is spelled.
	assert_eq!(
		uri("a?b&c%d@example.org"),
		"<mailto:a%3Fb%26c%25d@example.org>"
	);
	assert_eq!(
		unsubscribe("a?b&c%d@example.org"),
		"<mailto:a%3Fb%26c%25d@example.org?subject=unsubscribe>"
	);
}

#[test]
fn a_slash_in_the_local_part_is_percent_encoded() {
	// `/` is atext, so the address is one a client may submit, and it is a
	// path delimiter in a URI: RFC 6068 spells that address `a%2Fb@`.
	assert_eq!(uri("a/b@example.org"), "<mailto:a%2Fb@example.org>");
	assert_eq!(
		unsubscribe("a/b@example.org"),
		"<mailto:a%2Fb@example.org?subject=unsubscribe>"
	);
}

#[test]
fn an_ordinary_address_is_written_as_it_is() {
	assert_eq!(uri("team@example.org"), "<mailto:team@example.org>");
	assert_eq!(
		unsubscribe("team@example.org"),
		"<mailto:team@example.org?subject=unsubscribe>"
	);
}

#[test]
fn line_breaks_in_an_address_are_encoded_in_both_spellings() {
	let address = "a\r\nBcc:x@example.org";
	let uri = uri(address);
	let unsubscribe = unsubscribe(address);

	assert_eq!(uri, "<mailto:a%0D%0ABcc:x@example.org>");
	assert_eq!(
		unsubscribe,
		"<mailto:a%0D%0ABcc:x@example.org?subject=unsubscribe>"
	);
	assert!(!uri.contains(['\r', '\n']));
	assert!(!unsubscribe.contains(['\r', '\n']));
}

#[test]
fn angle_brackets_and_spaces_are_encoded() {
	assert_eq!(uri("a>b c@example.org"), "<mailto:a%3Eb%20c@example.org>");
}

#[test]
fn allowed_address_delimiters_are_kept() {
	assert_eq!(
		uri("a~b!c$d'e(f)g*h+i,j;k:l-m_n.o@example.org"),
		"<mailto:a~b!c$d'e(f)g*h+i,j;k:l-m_n.o@example.org>"
	);
}

#[test]
fn other_uri_delimiters_and_backslash_are_encoded() {
	assert_eq!(
		uri("a#b=c|d[e]f\\g{h}i^j`k\"l@example.org"),
		"<mailto:a%23b%3Dc%7Cd%5Be%5Df%5Cg%7Bh%7Di%5Ej%60k%22l@example.org>"
	);
}

#[test]
fn non_ascii_address_bytes_are_percent_encoded() {
	assert_eq!(uri("josé@example.org"), "<mailto:jos%C3%A9@example.org>");
}
