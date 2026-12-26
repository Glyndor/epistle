//! A command whose literals were folded into its line is longer than the
//! physical line may be: `split_line` bounds the folded line, not the physical
//! one. A SEARCH with several literals of the largest size is accepted, and a
//! folded line past the bound is refused.

use super::*;

#[test]
fn a_search_with_several_folded_literals_is_accepted() {
	let literal = "x".repeat(MAX_COMMAND_LITERAL);
	let keys = vec![format!("TEXT \"{literal}\""); 5].join(" ");
	let line = format!("a1 SEARCH {keys}");
	assert!(line.len() > MAX_COMMAND_LINE, "the folded line is longer");
	assert!(parse(&line, DEFAULT_APPEND_LIMIT).is_ok());
}

#[test]
fn a_folded_line_past_the_literal_bound_is_refused() {
	let literal = "x".repeat(MAX_LITERAL_COMMAND_LINE);
	let line = format!("a1 SEARCH TEXT \"{literal}\"");
	assert_eq!(
		parse(&line, DEFAULT_APPEND_LIMIT),
		Err(ParseError::Malformed)
	);
}
