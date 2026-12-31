use super::*;
use crate::antispam::bayes::{TokenTag, tokenize};
use crate::antispam::scoring_text::reading_v1::{
	lesson_tokens_v1, scoring_text as scoring_text_v1, tokenize_v1,
};

/// The legacy reading of a fixed set of messages, pinned: a change to the
/// frozen reading moves the tokens of every lesson it counted.
#[test]
fn the_legacy_reading_of_a_fixed_corpus_is_pinned() {
	let plain = b"Subject: Hello World\r\n\r\nhello there friend\r\n";
	assert_eq!(
		tokenize_v1(&scoring_text_v1(plain).text),
		["subject", "hello", "world", "there", "friend"]
	);
	let wide = "Subject: x\r\n\r\n日本語日本語日本語日本語\r\n";
	assert_eq!(
		tokenize_v1(&scoring_text_v1(wide.as_bytes()).text),
		["subject"]
	);
	let ligature = "Subject: ﬁne\r\n\r\ncafé\r\n";
	assert_eq!(
		tokenize_v1(&scoring_text_v1(ligature.as_bytes()).text),
		["subject", "ﬁne", "café"]
	);
}

#[test]
fn the_current_reading_gives_pairs_for_the_wide_run_and_the_same_words_otherwise() {
	let wide = "Subject: x\r\n\r\n日本語日本語日本語日本語\r\n";
	assert_eq!(
		tokenize(&scoring_text(wide.as_bytes()).text),
		["subject", "日本", "本語", "語日"]
	);
	let ligature = "Subject: ﬁne\r\n\r\ncafé\r\n";
	assert_eq!(
		tokenize(&scoring_text(ligature.as_bytes()).text),
		["subject", "fine", "café"]
	);
}

/// Three messages read by the frozen version-1 reading: a plain body, an
/// HTML body and a header with an encoded word. The lists are traced by
/// hand from the 0.19.0 code: the raw header block is split first, then the
/// body, and tokens are kept once each in the order they first appear.
#[test]
fn the_legacy_reading_of_plain_html_and_encoded_messages_is_pinned() {
	let plain = b"Subject: Quarterly plan\r\n\r\nSee the plan, the plan is ready\r\n";
	assert_eq!(
		tokenize_v1(&scoring_text_v1(plain).text),
		["subject", "quarterly", "plan", "see", "the", "is", "ready"]
	);
	let html = b"Content-Type: text/html\r\n\r\n<p>Win <b>money</b> now</p>\r\n";
	assert_eq!(
		tokenize_v1(&scoring_text_v1(html).text),
		["content", "type", "text", "html", "win", "money", "now"]
	);
	let encoded = b"Subject: =?UTF-8?Q?Hello_there?=\r\n\r\nbody text\r\n";
	assert_eq!(
		tokenize_v1(&scoring_text_v1(encoded).text),
		["subject", "utf", "hello", "there", "body", "text"]
	);
}

/// The part is already decoded when its links are read, so the reading looks
/// through all of it: a link past the first 256 KiB was counted in 0.19.2.
#[test]
fn the_legacy_reading_takes_the_host_of_a_link_late_in_an_html_part() {
	let message = format!(
		"Content-Type: text/html\r\n\r\n{}<a href=\"https://legacy.example.net/\">here</a>",
		" ".repeat(262_144)
	);
	assert_eq!(
		tokenize_v1(&scoring_text_v1(message.as_bytes()).text),
		[
			"content", "type", "text", "html", "here", "legacy", "example", "net"
		]
	);
}

/// The legacy bound on a token is in bytes, both in the reading of a message
/// and in the split of its text.
#[test]
fn the_legacy_reading_keeps_a_token_of_thirty_bytes_and_drops_one_of_thirty_one() {
	let fits = "é".repeat(15);
	let over = format!("{fits}a");
	assert_eq!((fits.len(), over.len()), (30, 31));
	assert_eq!(tokenize_v1(&format!("{fits} {over}")), [fits.as_str()]);
	let message = format!("Subject: x\r\n\r\n{fits} {over}\r\n");
	assert_eq!(
		tokenize_v1(&scoring_text_v1(message.as_bytes()).text),
		["subject", fits.as_str()]
	);
}

#[test]
fn the_legacy_lesson_keeps_every_token_that_fits_the_cap_and_samples_past_it() {
	let text = "gamma beta alpha";
	// The tags order the tokens alphabetically, so the sample is known.
	let tag_of = |token: &str| {
		let mut tag = TokenTag::default();
		tag[0] = token.as_bytes()[0];
		tag
	};
	assert_eq!(
		lesson_tokens_v1(text, 3, tag_of),
		["gamma", "beta", "alpha"]
	);
	assert_eq!(lesson_tokens_v1(text, 2, tag_of), ["alpha", "beta"]);
	assert!(lesson_tokens_v1(text, 0, tag_of).is_empty());
}
