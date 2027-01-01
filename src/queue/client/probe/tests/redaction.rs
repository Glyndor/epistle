//! What the probe shows of a refused `AUTH`.

use super::super::redact::refusal;
use super::*;

const TOKEN: &str = "AG1haWxlcgB0dXZ+";
const PASSWORD: &str = "correct-horse";
const LEFT_OUT: &str = "535 5.7.8 (text left out: it repeats the credentials)";

fn reason(raw: &str, password: &str) -> String {
	let DeliveryError::Permanent(reason) = refusal(535, raw, TOKEN, "mailer", password) else {
		panic!("a 535 is permanent");
	};
	reason
}

#[test]
fn a_repeated_secret_takes_the_whole_text_with_it() {
	let (head, tail) = TOKEN.split_at(9);
	let (middle, end) = tail.split_at(4);
	let filler = "x".repeat(495);
	for raw in [
		format!("535 5.7.8 rejected {TOKEN}\r\n"),
		format!("535-5.7.8 rejected {head}\r\n535 5.7.8 {tail}\r\n"),
		format!("535-5.7.8 {head}\r\n535-{middle}\r\n535 {end}\r\n"),
		format!("535 5.7.8 {filler} {TOKEN}\r\n"),
		format!("535 5.7.8 abc{TOKEN}def\r\n"),
		"535 5.7.8 rejected AG1haWxlcgB0dXZ-\r\n".to_string(),
		"535 5.7.8 rejected correct- horse\r\n".to_string(),
		"535 5.7.8 rejected CORRECT-HORSE\r\n".to_string(),
		"535 5.7.8 rejected Y29ycmVjdC1ob3JzZQ\r\n".to_string(),
	] {
		assert_eq!(reason(&raw, PASSWORD), LEFT_OUT, "{raw}");
	}
	assert_eq!(
		reason("535 5.7.8 rejected pa\u{1}ss\r\n", "pa\u{1}ss"),
		LEFT_OUT
	);
}

#[test]
fn an_ordinary_refusal_keeps_its_text_without_the_user_name() {
	assert_eq!(
		reason("535 5.7.8 authentication failed\r\n", PASSWORD),
		"535 5.7.8 authentication failed"
	);
	assert_eq!(
		reason("535 5.7.8 no such user MAILER\r\n", PASSWORD),
		"535 5.7.8 no such user ***"
	);
}

#[test]
fn a_password_of_four_characters_is_looked_for() {
	assert_eq!(reason("535 5.7.8 rejected wxyz\r\n", "wxyz"), LEFT_OUT);
	assert_eq!(
		reason("535 5.7.8 authentication failed\r\n", "wxyz"),
		"535 5.7.8 authentication failed"
	);
}

#[test]
fn a_password_too_short_to_look_for_leaves_the_text_out() {
	assert_eq!(
		reason("535 5.7.8 authentication failed\r\n", "abc"),
		LEFT_OUT
	);
}
