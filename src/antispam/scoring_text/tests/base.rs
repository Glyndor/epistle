//! What a message is reduced to before it is scored.

use super::*;
use crate::antispam::bayes::tokenize;

fn tokens_of(text: &str) -> Vec<String> {
	tokenize(text)
}

/// A multipart message with a text part and an attachment of `blob` bytes of
/// base64 made of letters and digits that do not repeat.
fn with_attachment(body: &str, blob: usize) -> Vec<u8> {
	let mut state = 0x2545_f491_4f6c_dd1du64;
	let mut encoded = String::with_capacity(blob + blob / 76 + 2);
	for index in 0..blob {
		state ^= state << 13;
		state ^= state >> 7;
		state ^= state << 17;
		encoded.push(
			b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
				[(state % 64) as usize] as char,
		);
		if index % 76 == 75 {
			encoded.push('\n');
		}
	}
	format!(
		"From: a@example.org\r\nSubject: hello\r\nMIME-Version: 1.0\r\n\
		 Content-Type: multipart/mixed; boundary=\"bb\"\r\n\r\n\
		 --bb\r\nContent-Type: text/plain\r\n\r\n{body}\r\n\
		 --bb\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=\"a.pdf\"\r\n\
		 Content-Transfer-Encoding: base64\r\n\r\n{encoded}\r\n--bb--\r\n"
	)
	.into_bytes()
}

/// A text part declared as RFC 3676 flowed text, with the body given and the
/// parameters of the `Content-Type` after `format=flowed`.
fn flowed(body: &str, params: &str) -> Vec<u8> {
	format!("Subject: x\r\nContent-Type: text/plain; format=flowed{params}\r\n\r\n{body}")
		.into_bytes()
}

/// A word the sender split across two lines is one word, as a person reads
/// it.
#[test]
fn a_flowed_word_split_across_lines_is_one_word() {
	let raw = flowed("the word is bro \r\nken now\r\n", "; delsp=yes");
	let tokens = tokens_of(&scoring_text(&raw).text);
	assert!(tokens.iter().any(|t| t == "broken"), "{tokens:?}");
	// The reading as sent stays, for a client that ignores the format.
	assert!(tokens.iter().any(|t| t == "bro"), "{tokens:?}");
}

/// Without `delsp` the space that marks the break is kept, so the words stay
/// apart.
#[test]
fn the_space_of_the_break_is_kept_without_delsp() {
	for params in ["", "; delsp=no"] {
		let raw = flowed("the word is bro \r\nken now\r\n", params);
		let tokens = tokens_of(&scoring_text(&raw).text);
		assert!(tokens.iter().any(|t| t == "bro"), "{params}: {tokens:?}");
		assert!(tokens.iter().any(|t| t == "ken"), "{params}: {tokens:?}");
		assert!(
			!tokens.iter().any(|t| t == "broken"),
			"{params}: {tokens:?}"
		);
	}
}

/// Two lines quoted the same way are joined; a line quoted another way ends
/// the paragraph.
#[test]
fn a_change_of_quote_depth_ends_the_paragraph() {
	let same = flowed("> the word is bro \r\n> ken now\r\n", "; delsp=yes");
	let tokens = tokens_of(&scoring_text(&same).text);
	assert!(tokens.iter().any(|t| t == "broken"), "{tokens:?}");

	let other = flowed("> the word is bro \r\nken now\r\n", "; delsp=yes");
	let tokens = tokens_of(&scoring_text(&other).text);
	assert!(tokens.iter().any(|t| t == "bro"), "{tokens:?}");
	assert!(tokens.iter().any(|t| t == "ken"), "{tokens:?}");
	assert!(!tokens.iter().any(|t| t == "broken"), "{tokens:?}");
}

/// The space a sender stuffed at the start of a line is an artifact of the
/// wire: the words are the words of the line.
#[test]
fn a_stuffed_line_reads_as_the_line_it_is() {
	let stuffed = tokens_of(&scoring_text(&flowed(" the word is here\r\n", "")).text);
	let plain = tokens_of(&scoring_text(&flowed("the word is here\r\n", "")).text);
	assert_eq!(stuffed, plain);
	assert!(stuffed.iter().any(|t| t == "word"), "{stuffed:?}");
}

/// The `-- ` that separates a signature ends the text: the signature is not
/// joined with it.
#[test]
fn the_signature_separator_ends_the_text() {
	let raw = flowed("the text\r\n-- \r\nsig \r\nnature\r\n", "; delsp=yes");
	let tokens = tokens_of(&scoring_text(&raw).text);
	assert!(tokens.iter().any(|t| t == "sig"), "{tokens:?}");
	assert!(tokens.iter().any(|t| t == "nature"), "{tokens:?}");
	assert!(!tokens.iter().any(|t| t == "signature"), "{tokens:?}");
}

/// A part that does not declare `format=flowed` is read as it is.
#[test]
fn a_part_that_is_not_flowed_is_read_as_it_is() {
	for header in [
		"Content-Type: text/plain\r\n",
		"Content-Type: text/plain; format=fixed\r\n",
	] {
		let raw = format!("Subject: x\r\n{header}\r\nthe word is bro\r\nken now\r\n");
		let tokens = tokens_of(&scoring_text(raw.as_bytes()).text);
		assert!(tokens.iter().any(|t| t == "bro"), "{header}: {tokens:?}");
		assert!(tokens.iter().any(|t| t == "ken"), "{header}: {tokens:?}");
		assert!(
			!tokens.iter().any(|t| t == "broken"),
			"{header}: {tokens:?}"
		);
	}
}

#[test]
fn a_plain_message_keeps_exactly_the_tokens_it_always_had() {
	let raw =
		b"From: a@example.org\r\nSubject: Cheap Pills\r\n\r\nBuy cheap pills at 50% off today\r\n";
	let reduced = scoring_text(raw);
	assert!(!reduced.clipped);
	assert_eq!(
		tokens_of(&reduced.text),
		tokens_of(&String::from_utf8_lossy(raw))
	);
}

#[test]
fn a_message_without_a_blank_line_is_read_as_it_is() {
	let reduced = scoring_text(b"cheap pills offer");
	assert_eq!(tokens_of(&reduced.text), ["cheap", "pills", "offer"]);
}

#[test]
fn an_attachment_is_not_text_and_costs_nothing() {
	let small = scoring_text(&with_attachment("agenda budget review", 1000));
	let large = scoring_text(&with_attachment("agenda budget review", 1_000_000));
	assert_eq!(small, large);
	assert!(!large.clipped);
	assert!(
		large.text.len() < 400,
		"the attachment leaked: {}",
		large.text.len()
	);
}

#[test]
fn a_text_part_sent_as_base64_is_read_decoded() {
	let raw = b"Subject: x\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\nY2hlYXAgcGlsbHMgb2ZmZXI=\r\n";
	let reduced = scoring_text(raw);
	let tokens = tokens_of(&reduced.text);
	assert!(
		["cheap", "pills", "offer"]
			.iter()
			.all(|word| tokens.iter().any(|t| t == word))
	);
}

#[test]
fn filler_that_is_not_made_of_tokens_costs_nothing() {
	let mut raw = b"Subject: x\r\n\r\nfirst spam paragraph ".to_vec();
	raw.extend(std::iter::repeat_n(b' ', 3 * MAX_TRAINING_BYTES));
	raw.extend(b"\n".repeat(MAX_TRAINING_BYTES));
	raw.extend("x ".repeat(MAX_TRAINING_BYTES).bytes());
	raw.extend(b"last spam paragraph\r\n");
	let reduced = scoring_text(&raw);
	assert!(!reduced.clipped);
	let tokens = tokens_of(&reduced.text);
	assert_eq!(tokens, ["subject", "first", "spam", "paragraph", "last"]);
}

#[test]
fn text_that_does_not_fit_is_cut_to_its_start_and_its_end() {
	let body: String = (0..60_000).map(|n| format!("wd{n:07x} ")).collect();
	let raw = format!("Subject: x\r\n\r\nstartword {body}endword\r\n");
	let reduced = scoring_text(raw.as_bytes());
	assert!(reduced.clipped);
	assert!(reduced.text.len() <= MAX_TRAINING_BYTES);
	assert!(reduced.text.starts_with("Subject startword"));
	assert!(reduced.text.trim_end().ends_with("endword"));
	assert!(!reduced.text.contains("wd0007530"), "the middle was kept");
	assert!(reduced.text.contains('\n'));
}

#[test]
fn text_that_just_fits_is_not_clipped() {
	// 25 000 tokens of 9 bytes and a space: 250 000 bytes.
	let body: String = (0..25_000).map(|n| format!("wd{n:07x} ")).collect();
	let reduced = scoring_text(format!("\r\n{body}").as_bytes());
	assert!(!reduced.clipped, "{} bytes", reduced.text.len());
	assert_eq!(tokens_of(&reduced.text).len(), 25_000);
}

#[test]
fn bytes_that_are_not_utf8_separate_words() {
	let mut raw = b"\r\nalpha".to_vec();
	raw.push(0xff);
	raw.extend(b"beta gamma");
	let tokens = tokens_of(&scoring_text(&raw).text);
	// Read as UTF-8 the byte separates the words; read as Latin-1, which is
	// what a person with an 8-bit charset sees, it is a letter of one.
	assert_eq!(tokens, ["alpha", "beta", "gamma", "alphaÿbeta"]);
}

/// Nesting deeper than the walk follows is read as bytes, not skipped.
#[test]
fn a_structure_the_walk_gives_up_on_is_read_as_bytes() {
	let mut raw = String::from("Subject: x\r\n");
	for level in 0..MAX_DEPTH + 5 {
		raw.push_str(&format!(
			"Content-Type: multipart/mixed; boundary=\"b{level}\"\r\n\r\n--b{level}\r\n"
		));
	}
	raw.push_str("Content-Type: text/plain\r\n\r\ndeepword\r\n");
	let reduced = scoring_text(raw.as_bytes());
	assert!(tokens_of(&reduced.text).iter().any(|t| t == "deepword"));
}

/// A text part larger than the decoding budget is not all of the text: the
/// message is read as bytes, start and end.
#[test]
fn a_text_part_past_the_budget_is_read_as_bytes() {
	let body = format!("startword {} endword", "filler ".repeat(MAX_DECODED / 4));
	let raw = format!("Subject: x\r\n\r\n{body}\r\n");
	let reduced = scoring_text(raw.as_bytes());
	let tokens = tokens_of(&reduced.text);
	assert!(tokens.iter().any(|t| t == "startword"));
	assert!(tokens.iter().any(|t| t == "endword"));
	assert!(reduced.clipped);
}

/// Words of two, three and four bytes per character, in a body long enough to
/// need cutting: the cut must land between characters, whatever the shift.
#[test]
fn a_long_body_of_multibyte_characters_is_cut_without_panicking() {
	let words = ["éé", "日本語", "ñandú", "𝐚𝐛𝐜", "ありがとう", "Привет"];
	for shift in 0..16 {
		let mut body = "q".repeat(shift);
		body.push(' ');
		let mut n = 0;
		while body.len() < 3 * MAX_TRAINING_BYTES {
			body.push_str(words[n % words.len()]);
			body.push_str(&format!("{n:x} "));
			n += 1;
		}
		let raw = format!("Subject: x\r\n\r\n{body}\r\n");
		let reduced = scoring_text(raw.as_bytes());
		assert!(reduced.clipped);
		assert!(reduced.text.len() <= MAX_TRAINING_BYTES);
		assert!(reduced.text.contains('\n'));
	}
}

/// Four-byte, 3-byte and 2-byte characters only, no ASCII between words.
#[test]
fn a_body_of_nothing_but_wide_characters_does_not_panic() {
	for unit in ["日本", "𝐚𝐛", "éé"] {
		let body = format!("{unit} ").repeat(MAX_TRAINING_BYTES);
		let reduced = scoring_text(format!("\r\n{body}").as_bytes());
		assert!(reduced.clipped);
	}
}

/// A part that declares two types is read as text by one client and as an
/// attachment by another: the text is read.
#[test]
fn a_part_that_declares_two_types_is_read_if_either_is_text() {
	let raw = b"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n\
		Content-Type: application/octet-stream\r\nContent-Type: text/plain\r\n\r\n\
		hiddenword\r\n--b--\r\n";
	let tokens = tokens_of(&scoring_text(raw).text);
	assert!(tokens.iter().any(|t| t == "hiddenword"));
}

/// A message the walk marks ambiguous is read both ways: the extracted text
/// and the raw bytes, so no reading hides content.
#[test]
fn an_ambiguous_message_is_read_as_bytes_too() {
	// The delimiter is a line two readers can split on differently, and the
	// part would be skipped as a pdf by the strict reading.
	let raw = b"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n\
		Content-Type: application/pdf\r\nContent-Disposition: attachment; filename=\"a.pdf\"\r\n\
		Content-Disposition: attachment; filename=\"a.exe\"\r\n\r\n\
		hiddenword\r\n--b--\r\n";
	let tokens = tokens_of(&scoring_text(raw).text);
	assert!(tokens.iter().any(|t| t == "hiddenword"), "{tokens:?}");
}

/// A reduction that fails is a message that was not read at all.
#[test]
fn a_failed_reduction_is_unread_and_never_clean() {
	fail_next_reduction();
	let reduced = scoring_text(b"Subject: x\r\n\r\nhello\r\n");
	assert!(reduced.unread && reduced.clipped && reduced.text.is_empty());
	let next = scoring_text(b"Subject: x\r\n\r\nhello\r\n");
	assert!(!next.unread && !next.clipped);
}
