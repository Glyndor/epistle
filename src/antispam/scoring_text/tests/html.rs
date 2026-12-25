//! HTML parts are scored for the words they show.

use super::*;
use crate::antispam::bayes::tokenize;

/// Lowercased tokens of `text`, as the classifier takes them.
pub(super) fn tokens_of(text: &str) -> Vec<String> {
	tokenize(text)
}

pub(super) fn html(body: &[u8], extra_headers: &str) -> Vec<u8> {
	let mut raw = b"Subject: x\r\nContent-Type: text/html; charset=utf-8\r\n".to_vec();
	raw.extend_from_slice(extra_headers.as_bytes());
	raw.extend_from_slice(b"\r\n");
	raw.extend_from_slice(body);
	raw
}

#[test]
fn a_template_scores_visible_words_without_markup() {
	let tokens = tokens_of(&scoring_text(&html(b"<style>.promo{color:red}</style><table class=\"wrapper\"><tr><td>Hello friend</td></tr></table>", "")).text);
	assert!(tokens.iter().any(|t| t == "hello"));
	assert!(tokens.iter().any(|t| t == "friend"));
	for word in ["table", "wrapper", "promo", "color", "td"] {
		assert!(!tokens.iter().any(|t| t == word), "{tokens:?}");
	}
}

#[test]
fn every_style_block_is_dropped() {
	let body = b"<style>.one{}</style>needle<style>.two{}</style><script>var three</script><STYLE>.four{}</STYLE >";
	let tokens = tokens_of(&scoring_text(&html(body, "")).text);
	assert!(tokens.iter().any(|t| t == "needle"), "{tokens:?}");
	for word in ["one", "two", "three", "four"] {
		assert!(!tokens.iter().any(|t| t == word), "{tokens:?}");
	}
}

#[test]
fn an_attribute_value_is_not_read() {
	let body = b"<td title=\"hidden > still hidden\">needle</td>";
	let tokens = tokens_of(&scoring_text(&html(body, "")).text);
	assert!(tokens.iter().any(|t| t == "needle"), "{tokens:?}");
	for word in ["hidden", "still"] {
		assert!(!tokens.iter().any(|t| t == word), "{tokens:?}");
	}
}

#[test]
fn inline_markup_joins_words_and_block_markup_separates_them() {
	for body in [b"V<b></b>iagra".as_slice(), b"V<!-- x -->iagra"] {
		assert!(
			tokens_of(&scoring_text(&html(body, "")).text)
				.iter()
				.any(|t| t == "viagra")
		);
	}
	let tokens = tokens_of(&scoring_text(&html(b"<td>one</td><td>two</td>", "")).text);
	assert!(tokens.iter().any(|t| t == "one"));
	assert!(tokens.iter().any(|t| t == "two"));
	assert!(!tokens.iter().any(|t| t == "onetwo"));
}

#[test]
fn entities_and_declared_single_byte_charsets_are_read() {
	assert!(
		tokens_of(&scoring_text(&html(b"&#86;iagra", "")).text)
			.iter()
			.any(|t| t == "viagra")
	);
	let raw =
		b"Subject: x\r\nContent-Type: text/html; charset=iso-8859-1\r\n\r\ncaf\xe9 &amp; noir";
	let tokens = tokens_of(&scoring_text(raw).text);
	assert!(tokens.iter().any(|t| t == "café"), "{tokens:?}");
	assert!(tokens.iter().any(|t| t == "noir"), "{tokens:?}");
}

#[test]
fn a_part_in_a_shifting_charset_is_read_as_stored() {
	let shifting = b"Subject: x\r\nContent-Type: text/html; charset=iso-2022-jp\r\n\r\n\x1b$B<a title=\"\x1b(Bneedle\">z";
	let tokens = tokens_of(&scoring_text(shifting).text);
	// The escape bytes are read as they are stored, so the `B` of the last
	// switch stays with the word that follows it.
	for word in ["bneedle", "title"] {
		assert!(tokens.iter().any(|t| t == word), "{tokens:?}");
	}
	let seven_bit =
		b"Subject: x\r\nContent-Type: text/html; charset=utf-7\r\n\r\n<table>needle</table>";
	let tokens = tokens_of(&scoring_text(seven_bit).text);
	for word in ["table", "needle"] {
		assert!(tokens.iter().any(|t| t == word), "{tokens:?}");
	}
}

#[test]
fn link_hosts_and_link_text_are_read() {
	let tokens = tokens_of(
		&scoring_text(&html(
			b"<a href=\"https://shop.example.com/x\">click</a>",
			"",
		))
		.text,
	);
	for word in ["click", "shop", "example", "com"] {
		assert!(tokens.iter().any(|t| t == word), "{tokens:?}");
	}
}

#[test]
fn uncertain_or_unclosed_markup_keeps_the_text() {
	for body in [
		b"<head>needle".as_slice(),
		b"<template>needle</template>",
		b"<style>needle",
		b"<svg><style><p>needle</p></style></svg>",
		b"<textarea><style></textarea>needle</style>",
		b"<a title=\"x>needle",
		b"<!-- needle",
		b"<noscript>needle</noscript>",
		b"<title>needle</title>",
		b"a < needle",
		b"<1 needle",
		b"<a b=\"x\"\">needle",
		b"<a =\">needle",
		b"<a b==\">needle",
		b"<a b=c\">needle",
		b"<!-- x --!>needle",
		b"<!-->needle",
		b"<style></stylex></style>needle",
		b"<!-- &amp; needle",
		b"<a title=\"&amp;>needle",
		b"</ x>needle",
		b"<a b=\"x\"\">needle <b title=\"y\">z",
		b"<a =\">needle <b title=\"y\">z",
		b"<a b==\">needle <b title=\"y\">z",
		b"<a b=c\">needle <b title=\"y\">z",
		b"<!x \">needle <b title=\"y\">z",
		b"</ \">needle <b title=\"y\">z",
		b"<select><textarea><a title=\"</textarea>needle\">z",
		b"<xmp><a title=\"</xmp>needle\">z",
		b"<title><a title=\"</title>needle\">z",
		b"<!--[if mso]>needle<![endif]-->",
		b"<textarea><a title=\"needle",
	] {
		let tokens = tokens_of(&scoring_text(&html(body, "")).text);
		assert!(
			tokens.iter().any(|t| t == "needle"),
			"body={body:?}, tokens={tokens:?}"
		);
	}
}

#[test]
fn mixed_declared_types_keep_html_tag_names() {
	let raw = html(b"<table>needle</table>", "Content-Type: text/plain\r\n");
	let tokens = tokens_of(&scoring_text(&raw).text);
	assert!(tokens.iter().any(|t| t == "table"), "{tokens:?}");
}

#[test]
fn plain_text_keeps_html_looking_words() {
	let raw = b"Subject: x\r\nContent-Type: text/plain\r\n\r\n<table>";
	assert!(
		tokens_of(&scoring_text(raw).text)
			.iter()
			.any(|t| t == "table")
	);
}

#[test]
fn long_unclosed_markup_candidates_finish_and_preserve_prefix_words() {
	for unit in [
		b"<".as_slice(),
		b"<a \"",
		b"<style>",
		b"<title>",
		b"</style",
		b"<!--",
		b"&amp;",
		b"<style></style",
		b"<title></title",
		b"<!--[if",
	] {
		let mut body = b"needle ".to_vec();
		let room = 1_048_576 - body.len();
		body.extend(unit.iter().copied().cycle().take(room));
		let tokens = tokens_of(&scoring_text(&html(&body, "")).text);
		assert!(tokens.iter().any(|t| t == "needle"), "{unit:?}");
	}
	let open = vec![b"<style>".as_slice(); 1_048_576].concat();
	assert!(
		super::super::html::visible(&open)
			.iter()
			.all(|b| *b == b' ')
	);
	let mut closed = open;
	closed.extend_from_slice(b"</style>");
	assert!(
		super::super::html::visible(&closed)
			.iter()
			.all(|b| *b == b' ')
	);
}

#[test]
fn a_document_keeps_title_and_visible_body_text() {
	let body = b"<!DOCTYPE html><html><head><title>News</title><style>.promo{color:red}</style></head><body><table class=\"wrapper\"><tr><td>Hello friend</td></tr></table></body></html>";
	let tokens = tokens_of(&scoring_text(&html(body, "")).text);
	for word in ["news", "hello", "friend"] {
		assert!(tokens.iter().any(|t| t == word), "{tokens:?}");
	}
	for word in ["promo", "color"] {
		assert!(!tokens.iter().any(|t| t == word), "{tokens:?}");
	}
}

#[test]
fn html_template_scores_more_text_words_than_plain_markup() {
	let body: String = (0..200)
		.map(|i| {
			format!("<tr class=\"row{i}\" style=\"color:red\"><td>visibleword{i:03}</td></tr>")
		})
		.collect();
	let html_tokens = tokens_of(&scoring_text(&html(body.as_bytes(), "")).text);
	let plain_raw = format!("Subject: x\r\nContent-Type: text/plain\r\n\r\n{body}");
	let plain_tokens = tokens_of(&scoring_text(plain_raw.as_bytes()).text);
	let visible_count = (0..200)
		.filter(|i| {
			html_tokens
				.iter()
				.any(|t| t == &format!("visibleword{i:03}"))
		})
		.count();
	assert!(
		visible_count as f64 / html_tokens.len() as f64 > 0.9,
		"{visible_count}/{}",
		html_tokens.len()
	);
	let plain_visible = (0..200)
		.filter(|i| {
			plain_tokens
				.iter()
				.any(|t| t == &format!("visibleword{i:03}"))
		})
		.count();
	assert!(
		(plain_visible as f64 / plain_tokens.len() as f64) < 0.5,
		"{plain_visible}/{}",
		plain_tokens.len()
	);
}

#[test]
fn phrasing_elements_do_not_split_a_word() {
	for tag in ["time", "samp", "q", "cite", "data", "bdi"] {
		let body = format!("buy<{tag}>now</{tag}>");
		let tokens = tokens_of(&scoring_text(&html(body.as_bytes(), "")).text);
		assert!(tokens.iter().any(|t| t == "buynow"), "{tag}: {tokens:?}");
	}
}

fn charset_html(charset: &str, body: &[u8]) -> Vec<u8> {
	let mut raw =
		format!("Subject: x\r\nContent-Type: text/html; charset={charset}\r\n\r\n").into_bytes();
	raw.extend_from_slice(body);
	raw
}

#[test]
fn a_quote_of_the_other_kind_does_not_end_an_attribute() {
	let body = b"<td title='say \"hi\" > x'>needle</td>";
	let tokens = tokens_of(&scoring_text(&html(body, "")).text);
	assert!(tokens.iter().any(|t| t == "needle"), "{tokens:?}");
	for word in ["say", "hi", "x"] {
		assert!(!tokens.iter().any(|t| t == word), "{tokens:?}");
	}
}

#[test]
fn an_end_tag_inside_an_attribute_of_a_raw_element_is_not_read() {
	for name in [
		"svg",
		"math",
		"iframe",
		"noembed",
		"noframes",
		"plaintext",
		"select",
		"template",
	] {
		let body = format!("<{name}><a title=\"</{name}>needle\">z");
		let tokens = tokens_of(&scoring_text(&html(body.as_bytes(), "")).text);
		assert!(tokens.iter().any(|t| t == "needle"), "{name}: {tokens:?}");
	}
	let tokens = tokens_of(&scoring_text(&html(b"<SVG><text>needle</text></SVG>", "")).text);
	assert!(tokens.iter().any(|t| t == "needle"), "{tokens:?}");
}

#[test]
fn declared_utf16_and_other_charsets_read_markup_as_markup() {
	for charset in ["utf-16le", "ucs-2", "unicode", "hz-gb-2312"] {
		let raw = charset_html(charset, b"<table>needle</table>");
		let tokens = tokens_of(&scoring_text(&raw).text);
		assert!(tokens.iter().any(|t| t == "table"), "{charset}: {tokens:?}");
	}
	let tokens = tokens_of(&scoring_text(&html(b"<table>\x00needle", "")).text);
	assert!(tokens.iter().any(|t| t == "table"), "{tokens:?}");
	let tokens = tokens_of(&scoring_text(&html(b"<table>\x1b$Bneedle", "")).text);
	assert!(tokens.iter().any(|t| t == "table"), "{tokens:?}");
}

#[test]
fn visible_decodes_entities_once() {
	let out = super::super::html::visible(b"<p>&lt;table&gt; needle</p>");
	let text = String::from_utf8_lossy(&out);
	assert!(text.contains("<table>"), "{text}");
	assert!(text.contains("needle"), "{text}");
	assert_eq!(
		super::super::html::visible(b"&amp;lt;b&amp;gt;"),
		b"&lt;b&gt;"
	);
}

#[test]
fn a_truncated_tag_at_the_end_keeps_the_text_before_it() {
	for tail in ["<", "</", "<a", "<!", "<!--", "<a title=\"x"] {
		let body = format!("needle{tail}");
		let out = super::super::html::visible(body.as_bytes());
		assert!(
			out.starts_with(b"needle"),
			"{tail}: {:?}",
			String::from_utf8_lossy(&out)
		);
	}
}

#[test]
fn every_inline_element_joins_the_words_around_it() {
	let inline = [
		"a", "abbr", "b", "big", "code", "del", "em", "font", "i", "ins", "kbd", "label", "mark",
		"s", "small", "span", "strike", "strong", "sub", "sup", "tt", "u", "var", "bdi", "bdo",
		"cite", "data", "dfn", "nobr", "q", "samp", "time",
	];
	for name in inline {
		let body = format!("buy<{name}>now</{name}>");
		let tokens = tokens_of(&scoring_text(&html(body.as_bytes(), "")).text);
		assert!(tokens.iter().any(|t| t == "buynow"), "{name}: {tokens:?}");
	}
	let tokens = tokens_of(&scoring_text(&html(b"buy<wbr>now", "")).text);
	assert!(tokens.iter().any(|t| t == "buynow"), "{tokens:?}");
	let tokens = tokens_of(&scoring_text(&html(b"buy<br>now", "")).text);
	assert!(tokens.iter().any(|t| t == "buy"), "{tokens:?}");
	assert!(tokens.iter().any(|t| t == "now"), "{tokens:?}");
	assert!(!tokens.iter().any(|t| t == "buynow"), "{tokens:?}");
}

#[test]
fn a_spaced_attribute_value_with_a_greater_than_sign_is_not_read() {
	let body = b"<td title = \"a > b\">needle</td>";
	let tokens = tokens_of(&scoring_text(&html(body, "")).text);
	assert!(tokens.iter().any(|t| t == "needle"), "{tokens:?}");
	for word in ["a", "b"] {
		assert!(!tokens.iter().any(|t| t == word), "{tokens:?}");
	}
}

#[test]
fn comments_are_hidden_but_conditional_comments_show_their_content() {
	let tokens = tokens_of(&scoring_text(&html(b"<!-- hidden -->needle", "")).text);
	assert!(tokens.iter().any(|t| t == "needle"), "{tokens:?}");
	assert!(!tokens.iter().any(|t| t == "hidden"), "{tokens:?}");
	let tokens = tokens_of(&scoring_text(&html(b"<!--[IF mso]>shown<![endif]-->", "")).text);
	assert!(tokens.iter().any(|t| t == "shown"), "{tokens:?}");
}

#[test]
fn textarea_entities_are_decoded_into_words() {
	let tokens = tokens_of(&scoring_text(&html(b"<textarea>one&amp;two</textarea>", "")).text);
	assert!(tokens.iter().any(|t| t == "one"), "{tokens:?}");
	assert!(tokens.iter().any(|t| t == "two"), "{tokens:?}");
}

#[test]
fn a_plain_text_part_of_an_alternative_is_not_read_as_markup() {
	let raw = b"Subject: x\r\nContent-Type: multipart/alternative; boundary=BB\r\n\r\n--BB\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n<table>x\r\n--BB\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<td>needle</td>\r\n--BB--\r\n";
	let tokens = tokens_of(&scoring_text(raw).text);
	assert!(tokens.iter().any(|t| t == "table"), "{tokens:?}");
	// The tokenizer drops one-letter words, so the word is a long one.
	assert!(tokens.iter().any(|t| t == "needle"), "{tokens:?}");
	assert!(!tokens.iter().any(|t| t == "td"), "{tokens:?}");
}

#[test]
fn an_inner_tag_with_a_shorter_name_does_not_move_the_end_of_the_stored_element() {
	let body = b"<template><b title=\">\">needle</b></template><td>friend</td>";
	let tokens = tokens_of(&scoring_text(&html(body, "")).text);
	assert!(tokens.iter().any(|t| t == "needle"), "{tokens:?}");
	assert!(tokens.iter().any(|t| t == "friend"), "{tokens:?}");
	assert!(!tokens.iter().any(|t| t == "td"), "{tokens:?}");
}

#[test]
fn an_inner_tag_with_a_longer_name_does_not_move_the_end_of_the_stored_element() {
	let body = b"<svg><foreignObject title=\">\">needle</foreignObject></svg><td>friend</td>";
	let tokens = tokens_of(&scoring_text(&html(body, "")).text);
	assert!(tokens.iter().any(|t| t == "needle"), "{tokens:?}");
	assert!(tokens.iter().any(|t| t == "friend"), "{tokens:?}");
	assert!(!tokens.iter().any(|t| t == "td"), "{tokens:?}");
}

#[test]
fn a_tag_cut_inside_a_stored_element_does_not_panic() {
	let tokens = tokens_of(&scoring_text(&html(b"<template>needle<b", "")).text);
	assert!(tokens.iter().any(|t| t == "needle"), "{tokens:?}");
	let _ = scoring_text(&html(b"<template><b", ""));
}

#[test]
fn a_stored_element_ends_a_word_as_an_element_end_does() {
	let tokens =
		tokens_of(&scoring_text(&html(b"<template>alphaword</template>betaword", "")).text);
	assert!(tokens.iter().any(|t| t == "alphaword"), "{tokens:?}");
	assert!(tokens.iter().any(|t| t == "betaword"), "{tokens:?}");
}

#[test]
fn an_unquoted_value_ending_in_a_slash_does_not_close_the_tag() {
	// `<svg href=x/>` is not self-closing: the outer svg is still open, so
	// the markup after its end tag is read as markup.
	let body = b"<svg><svg href=x/></svg><td>friend</td>";
	let tokens = tokens_of(&scoring_text(&html(body, "")).text);
	assert!(tokens.iter().any(|t| t == "friend"), "{tokens:?}");
	assert!(tokens.iter().any(|t| t == "td"), "{tokens:?}");
}
