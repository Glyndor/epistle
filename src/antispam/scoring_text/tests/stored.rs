//! Readings of a stored HTML element: what the text inside it and the
//! markup after it are taken to be.

use super::html::{html, tokens_of};
use super::*;

fn assert_words(body: &[u8], words: &[&str]) {
	let tokens = tokens_of(&scoring_text(&html(body, "")).text);
	for word in words {
		assert!(tokens.iter().any(|t| t == word), "{word}: {tokens:?}");
	}
}

fn assert_not_words(body: &[u8], words: &[&str]) {
	let tokens = tokens_of(&scoring_text(&html(body, "")).text);
	for word in words {
		assert!(!tokens.iter().any(|t| t == word), "{word}: {tokens:?}");
	}
}

#[test]
fn text_after_an_iframe_and_a_table_is_read_and_its_markup_is_not() {
	let body = b"<iframe>needle</iframe><table class=\"wrapper\"><td>friend</td>";
	assert_words(body, &["needle", "friend"]);
	assert_not_words(body, &["table", "wrapper", "td"]);
}

#[test]
fn a_self_closing_inner_tag_opens_nothing() {
	for body in [
		b"<svg><script/></svg><td>friend</td>".as_slice(),
		b"<math><math/></math><td>friend</td>",
		b"<svg><svg a=\"b\"/></svg><td>friend</td>",
	] {
		assert_words(body, &["friend"]);
		assert_not_words(body, &["td"]);
	}
}

#[test]
fn a_slash_not_right_before_the_end_of_a_tag_does_not_close_it() {
	for body in [
		b"<svg><svg/ ></svg><td>friend</td>".as_slice(),
		b"<svg><svg a=x/ ></svg><td>friend</td>",
	] {
		assert_words(body, &["friend", "td"]);
	}
}

#[test]
fn plaintext_reads_everything_after_it_as_text() {
	let body = b"<PLAINTEXT>needle<style>hidden{}</style>visible";
	assert_words(body, &["needle", "hidden", "visible"]);
}

#[test]
fn an_inner_template_with_a_capital_name_opens_a_level() {
	let body = b"<template><TEMPLATE>inner</template><td>friend</td>";
	assert_words(body, &["friend", "td"]);
}

#[test]
fn a_raw_text_element_without_its_end_tag_does_not_hide_the_rest() {
	for body in [
		b"<svg><script>inner</svg><td>friend</td>".as_slice(),
		b"<template><script>inner</template><td>friend</td>",
	] {
		assert_words(body, &["friend", "td"]);
	}
}

#[test]
fn a_quote_inside_a_stored_element_attribute_does_not_hide_the_end_tag() {
	let body = b"<template><template a=\"open></template><td>friend</td>";
	assert_words(body, &["friend", "td"]);
}

#[test]
fn markup_after_an_empty_stored_element_is_read_as_markup() {
	for empty in [
		"<template></template>",
		"<noscript></noscript>",
		"<textarea></textarea>",
	] {
		let body = format!("{empty}<table class=\"wrapper\"><td>Hello friend</td></table>");
		let tokens = tokens_of(&scoring_text(&html(body.as_bytes(), "")).text);
		assert!(tokens.iter().any(|t| t == "hello"), "{empty}: {tokens:?}");
		assert!(tokens.iter().any(|t| t == "friend"), "{empty}: {tokens:?}");
		for word in ["table", "wrapper", "class", "td"] {
			assert!(!tokens.iter().any(|t| t == word), "{empty}: {tokens:?}");
		}
	}
}

#[test]
fn a_stored_element_with_nested_same_name_ends_at_its_own_end_tag() {
	let body = b"<template><template>one</template>two</template><td>three</td>";
	let tokens = tokens_of(&scoring_text(&html(body, "")).text);
	assert!(tokens.iter().any(|t| t == "three"), "{tokens:?}");
	assert!(!tokens.iter().any(|t| t == "td"), "{tokens:?}");
}

#[test]
fn an_unclosed_stored_element_keeps_the_rest_as_text() {
	let body = b"<template></template-x><table class=\"wrapper\"><td>needle</td>";
	let tokens = tokens_of(&scoring_text(&html(body, "")).text);
	assert!(tokens.iter().any(|t| t == "needle"), "{tokens:?}");
	assert!(tokens.iter().any(|t| t == "wrapper"), "{tokens:?}");
}

/// Asserts that each of `present` is a token and that `td` is not one.
fn assert_tokens(body: &[u8], present: &[&str], td_absent: bool) {
	let tokens = tokens_of(&scoring_text(&html(body, "")).text);
	for word in present {
		assert!(tokens.iter().any(|t| t == word), "{word}: {tokens:?}");
	}
	if td_absent {
		assert!(!tokens.iter().any(|t| t == "td"), "{tokens:?}");
	}
}

#[test]
fn plaintext_has_no_end_tag_and_keeps_the_rest_as_text() {
	assert_tokens(
		b"<plaintext>needle</plaintext><style>hidden{}</style>visible",
		&["needle", "hidden", "visible"],
		false,
	);
}

#[test]
fn a_script_inside_a_stored_template_ends_at_its_own_end_tag() {
	assert_tokens(
		b"<template><script>var s=\"</template><style>hidden{}</style>\";</script></template><td>three</td>",
		&["hidden", "three"],
		true,
	);
}

#[test]
fn a_self_closing_template_inside_a_template_opens_nothing_outside_svg() {
	assert_tokens(
		b"<template><template/></template><style>hidden{}</style>visible",
		&["hidden", "visible"],
		false,
	);
}

#[test]
fn a_self_closing_svg_inside_svg_opens_nothing() {
	assert_tokens(b"<svg><svg/></svg><td>three</td>", &["three"], true);
}

#[test]
fn a_comment_inside_a_stored_template_hides_its_end_tag() {
	assert_tokens(
		b"<template><!-- </template> --><style>needle{}</style></template><td>three</td>",
		&["needle", "three"],
		true,
	);
}

#[test]
fn a_quoted_end_tag_inside_a_stored_template_is_not_read() {
	let body =
		b"<template><td title=\"</template>\">needle</td></template><style>hidden{}</style>visible";
	let tokens = tokens_of(&scoring_text(&html(body, "")).text);
	assert!(tokens.iter().any(|t| t == "needle"), "{tokens:?}");
	assert!(tokens.iter().any(|t| t == "visible"), "{tokens:?}");
	assert!(!tokens.iter().any(|t| t == "hidden"), "{tokens:?}");
}

#[test]
fn an_upper_case_stored_svg_ends_at_its_end_tag() {
	let body = b"<SVG><text>needle</SVG><style>hidden{}</style>visible";
	let tokens = tokens_of(&scoring_text(&html(body, "")).text);
	assert!(tokens.iter().any(|t| t == "needle"), "{tokens:?}");
	assert!(tokens.iter().any(|t| t == "visible"), "{tokens:?}");
	assert!(!tokens.iter().any(|t| t == "hidden"), "{tokens:?}");
}

#[test]
fn a_nested_stored_template_keeps_the_style_after_it() {
	assert_tokens(
		b"<template><template>first</template><style>hidden{}</style>",
		&["first", "hidden"],
		false,
	);
}

#[test]
fn an_end_tag_with_a_space_before_its_bracket_closes_the_stored_element() {
	assert_tokens(
		b"<template>first</template >second<td>three</td>",
		&["first", "second", "three"],
		true,
	);
}

#[test]
fn a_truncated_stored_end_tag_keeps_the_text() {
	assert_tokens(b"<template>first</template", &["first"], false);
}

#[test]
fn an_unclosed_script_inside_a_stored_template_keeps_the_rest() {
	assert_tokens(
		b"<template><script>needle</template><td>three</td>",
		&["needle", "three"],
		false,
	);
}
