//! Tests for Sieve match types, comparators and positional-argument parsing.

use super::*;

fn tag(name: &str) -> Argument {
	Argument::Tag(name.to_string())
}
fn str_arg(value: &str) -> Argument {
	Argument::Str(value.to_string())
}

#[test]
fn default_match_is_case_insensitive_is() {
	let spec = match_spec(&[]);
	assert!(spec.test_simple("Hello", "hello"));
	assert!(!spec.test_simple("Hello", "help"));
}

#[test]
fn octet_comparator_is_case_sensitive() {
	let args = [tag("comparator"), str_arg("i;octet")];
	let spec = match_spec(&args);
	assert!(spec.test_simple("Hello", "Hello"));
	assert!(!spec.test_simple("Hello", "hello"));
}

#[test]
fn the_comparator_name_is_read_without_letter_case() {
	// "I;OCTET" is the exact comparator, not the casemap default.
	let octet = match_spec(&[tag("comparator"), str_arg("I;OCTET")]);
	assert!(!octet.test_simple("Hello", "hello"));
	assert!(octet.test_simple("Hello", "Hello"));
	// "I;ASCII-NUMERIC" compares numbers: 10 is greater than 2.
	let numeric = match_spec(&[
		tag("value"),
		str_arg("gt"),
		tag("comparator"),
		str_arg("I;ASCII-NUMERIC"),
	]);
	assert!(numeric.test_simple("10", "2"));
}

#[test]
fn value_relational_numeric() {
	let args = [
		tag("value"),
		str_arg("ge"),
		tag("comparator"),
		str_arg("i;ascii-numeric"),
	];
	let spec = match_spec(&args);
	// 10 >= 2 numerically (lexically "10" < "2", so this proves numeric order).
	assert!(spec.test_simple("10", "2"));
	assert!(!spec.test_simple("1", "2"));
}

#[test]
fn ascii_numeric_non_number_is_infinity() {
	let args = [
		tag("value"),
		str_arg("gt"),
		tag("comparator"),
		str_arg("i;ascii-numeric"),
	];
	let spec = match_spec(&args);
	// A non-numeric value sorts after every number (RFC 4790 §9.1.1).
	assert!(spec.test_simple("abc", "999999"));
}

#[test]
fn count_rel_and_count_matches() {
	let args = [
		tag("count"),
		str_arg("ge"),
		tag("comparator"),
		str_arg("i;ascii-numeric"),
	];
	let spec = match_spec(&args);
	let rel = spec.count_rel().expect("count rel");
	assert!(spec.count_matches(rel, 3, "2"));
	assert!(!spec.count_matches(rel, 1, "2"));
}

#[test]
fn positional_groups_skip_tag_arguments() {
	// :comparator's "i;octet" and :value's "gt" must not become positional.
	let args = [
		tag("comparator"),
		str_arg("i;octet"),
		tag("value"),
		str_arg("gt"),
		str_arg("Subject"),
		Argument::StrList(vec!["a".to_string(), "b".to_string()]),
	];
	let groups = positional_groups(&args);
	assert_eq!(
		groups,
		vec![
			vec!["Subject".to_string()],
			vec!["a".to_string(), "b".to_string()]
		]
	);
	assert_eq!(
		positional_strings(&args),
		vec!["Subject".to_string(), "a".to_string(), "b".to_string()]
	);
}

#[test]
fn positional_groups_skip_the_arguments_of_content_zone_and_flags() {
	// The content type, the zone and the flag list are arguments of their tags,
	// not keys or names.
	let args = [
		tag("content"),
		str_arg("text"),
		tag("zone"),
		str_arg("+0100"),
		tag("flags"),
		Argument::StrList(vec!["\\Seen".to_string()]),
		str_arg("Subject"),
	];
	assert_eq!(positional_strings(&args), vec!["Subject".to_string()]);
}

#[test]
fn matches_captures_into_vars() {
	let args = [tag("matches")];
	let spec = match_spec(&args);
	let mut env = Env::default();
	assert!(spec.test("bob@example.net", "*@*", &mut env));
	assert_eq!(env.get("1"), Some("bob"));
	assert_eq!(env.get("2"), Some("example.net"));
}

#[test]
fn ascii_case_is_ignored_and_a_key_longer_than_the_value_is_not_found() {
	assert!(contains_ignoring_case("AB", "ab"));
	assert!(!contains_ignoring_case("abc", "abcd"));
}

#[test]
fn a_contains_key_longer_than_the_value_costs_a_unit_not_its_length() {
	let contains = match_spec(&[tag("contains")]);
	// Such a key is answered without a pass, so it is not charged five times its length.
	assert_eq!(contains.read_cost("ab", &"x".repeat(1000)), (0, 1));
	// A key that fits pays the pass over the value and five times its length.
	assert_eq!(contains.read_cost("abcdef", "cd"), (1, 10));
}
