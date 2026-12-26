use crate::sieve::ast::Argument;
use crate::sieve::vars::modifiers::{apply_all, of};

fn tags(names: &[&str]) -> Vec<Argument> {
	names
		.iter()
		.map(|n| Argument::Tag((*n).to_string()))
		.collect()
}

fn set(names: &[&str], value: &str) -> String {
	let modifiers = of(&tags(names)).expect("the modifiers do not clash");
	apply_all(&modifiers, value)
}

#[test]
fn the_rfc_5229_examples_hold() {
	// RFC 5229 section 4.1: `a` holds "juMBlEd lETteRS".
	let a = "juMBlEd lETteRS";
	assert_eq!(set(&["length"], a), "15");
	assert_eq!(set(&["lower"], a), "jumbled letters");
	assert_eq!(set(&["upperfirst"], a), "JuMBlEd lETteRS");
	assert_eq!(set(&["upperfirst", "lower"], a), "Jumbled letters");
	assert_eq!(set(&["quotewildcard"], "Rock*"), "Rock\\*");
}

#[test]
fn quotewildcard_escapes_the_three_special_characters() {
	assert_eq!(set(&["quotewildcard"], "a*b?c\\d"), "a\\*b\\?c\\\\d");
}

#[test]
fn length_counts_characters_not_octets() {
	assert_eq!(set(&["length"], "héllo"), "5");
}

#[test]
fn two_modifiers_of_the_same_precedence_clash() {
	assert!(of(&tags(&["lower", "upper"])).is_none());
	assert!(of(&tags(&["lowerfirst", "upperfirst"])).is_none());
	assert!(of(&tags(&["lower", "length"])).is_some());
}

#[test]
fn a_tag_that_is_not_a_modifier_is_not_read() {
	assert_eq!(set(&["bogus", "upper"], "ab"), "AB");
}
