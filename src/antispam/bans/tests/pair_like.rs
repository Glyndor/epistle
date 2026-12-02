//! The `LIKE` pattern that clears the pair subjects of one account escapes
//! the characters `LIKE` gives a meaning to, so `j_smith` never matches
//! `jxsmith`.

use super::pair_like_pattern;

/// Match `text` against a `LIKE` pattern whose escape character is a backslash,
/// with `%` as the only wildcard that appears at the end of the pattern.
fn like(pattern: &str, text: &str) -> bool {
	let mut chars = pattern.chars().peekable();
	let mut literal = String::new();
	while let Some(c) = chars.next() {
		match c {
			'\\' => literal.push(chars.next().expect("escaped character")),
			'%' => return text.starts_with(&literal),
			'_' => panic!("unescaped underscore in {pattern}"),
			other => literal.push(other),
		}
	}
	text == literal
}

#[test]
fn a_plain_name_keeps_the_prefix_and_the_trailing_wildcard() {
	assert_eq!(pair_like_pattern("alice"), "pair:alice|%");
	assert_eq!(pair_like_pattern("Alice"), "pair:alice|%");
}

#[test]
fn underscore_percent_and_backslash_are_escaped() {
	assert_eq!(pair_like_pattern("j_smith"), "pair:j\\_smith|%");
	assert_eq!(pair_like_pattern("a%b"), "pair:a\\%b|%");
	assert_eq!(pair_like_pattern("a\\b"), "pair:a\\\\b|%");
}

#[test]
fn a_name_with_wildcards_matches_only_its_own_pairs() {
	let pattern = pair_like_pattern("j_s%mith");
	assert!(like(&pattern, "pair:j_s%mith|203.0.113.0"));
	assert!(!like(&pattern, "pair:jxsymith|203.0.113.0"));
	assert!(!like(&pattern, "pair:j_sXXmith|203.0.113.0"));
}
