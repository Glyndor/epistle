//! A TAB is accepted inside a quoted string, where RFC 9051 allows it, and is
//! refused anywhere else on the line. CR, LF and NUL stay refused, also inside
//! a quoted string.

use super::*;

#[test]
fn a_tab_inside_a_quoted_mailbox_name_is_kept() {
	let parsed = parse("a1 CREATE \"a\tb\"", DEFAULT_APPEND_LIMIT).expect("parses");
	assert_eq!(
		parsed.command,
		Command::Create {
			mailbox: "a\tb".to_string()
		}
	);
}

#[test]
fn a_tab_inside_a_quoted_search_string_is_accepted() {
	assert!(
		parse("a1 SEARCH TEXT \"x\ty\"", DEFAULT_APPEND_LIMIT).is_ok(),
		"a TAB in a quoted search string is part of the string"
	);
}

#[test]
fn a_tab_outside_a_quoted_string_is_refused() {
	assert_eq!(
		parse("a1 CREATE a\tb", DEFAULT_APPEND_LIMIT),
		Err(ParseError::Malformed)
	);
}

#[test]
fn a_quote_inside_an_atom_does_not_open_a_quoted_string() {
	assert_eq!(
		parse("a1 CREATE a\"b\tc\"", DEFAULT_APPEND_LIMIT),
		Err(ParseError::Malformed)
	);
}

#[test]
fn carriage_return_line_feed_and_nul_are_refused_inside_a_quoted_string() {
	for control in ["\r", "\n", "\0"] {
		let line = format!("a1 CREATE \"a{control}b\"");
		assert_eq!(
			parse(&line, DEFAULT_APPEND_LIMIT),
			Err(ParseError::Malformed),
			"{control:?} inside a quoted string"
		);
	}
}

#[test]
fn an_escaped_backslash_closes_the_quote_so_a_tab_after_it_is_refused() {
	assert_eq!(
		parse("a1 SEARCH TEXT \"a\\\\\"\tb", DEFAULT_APPEND_LIMIT),
		Err(ParseError::Malformed)
	);
}

#[test]
fn an_escaped_quote_keeps_the_string_open_so_a_tab_inside_is_accepted() {
	assert!(
		parse("a1 SEARCH TEXT \"a\\\"\tb\"", DEFAULT_APPEND_LIMIT).is_ok(),
		"a TAB after an escaped quote is still inside the quoted string"
	);
}
