//! Unit tests for the LLM classifier: pure logic (no HTTP).

use super::*;

#[test]
fn parse_reply_quarantines_on_high_confidence_spam() {
	assert_eq!(
		parse_reply(completion(r#"{"spam":true,"confidence":0.9}"#).as_bytes()),
		ConsultOutcome::Verdict(HookVerdict::Quarantine)
	);
}

#[test]
fn parse_reply_accepts_on_low_confidence_spam() {
	assert_eq!(
		parse_reply(completion(r#"{"spam":true,"confidence":0.5}"#).as_bytes()),
		ConsultOutcome::Verdict(HookVerdict::Accept)
	);
}

#[test]
fn parse_reply_accepts_when_not_spam() {
	assert_eq!(
		parse_reply(completion(r#"{"spam":false,"confidence":0.99}"#).as_bytes()),
		ConsultOutcome::Verdict(HookVerdict::Accept)
	);
}

#[test]
fn parse_reply_counts_a_bare_verdict_without_the_envelope_as_a_failure() {
	// The verdict sent without the chat-completions envelope is not a reply
	// any compatible endpoint returns, so it is not read as an acceptance.
	assert_eq!(
		parse_reply(br#"{"spam":false,"confidence":0.99}"#),
		ConsultOutcome::Failed
	);
	assert_eq!(
		parse_reply(br#"{"spam":true,"confidence":0.99}"#),
		ConsultOutcome::Failed
	);
}

#[test]
fn parse_reply_counts_a_reply_without_choices_as_a_failure() {
	assert_eq!(
		parse_reply(br#"{"id":"x","object":"chat.completion","choices":[]}"#),
		ConsultOutcome::Failed
	);
	assert_eq!(
		parse_reply(br#"{"id":"x","object":"chat.completion"}"#),
		ConsultOutcome::Failed
	);
}

#[test]
fn parse_reply_counts_malformed_content_as_a_failure() {
	assert_eq!(parse_reply(b"not json"), ConsultOutcome::Failed);
	assert_eq!(parse_reply(b""), ConsultOutcome::Failed);
	assert_eq!(
		parse_reply(completion("not json").as_bytes()),
		ConsultOutcome::Failed
	);
	assert_eq!(
		parse_reply(completion(r#"{"spam":true}"#).as_bytes()),
		ConsultOutcome::Failed
	);
}

#[test]
fn parse_reply_accepts_an_out_of_range_confidence_below_the_bar() {
	// A confidence outside [0, 1] is read as given: below the bar it is a
	// weak signal, so the message is accepted.
	assert_eq!(
		parse_reply(completion(r#"{"spam":true,"confidence":-0.1}"#).as_bytes()),
		ConsultOutcome::Verdict(HookVerdict::Accept)
	);
}

#[test]
fn extract_safe_headers_keeps_only_trusted_three() {
	let raw = b"From: alice@example.org\r\n\
Subject: hi there\r\n\
Reply-To: bob@example.org\r\n\
Authorization: Bearer should-not-leak\r\n\
Received: from foo by bar\r\n\
DKIM-Signature: v=1; a=rsa-sha256\r\n\
\r\n\
body";
	let kept = extract_safe_headers(raw);
	let joined = kept.join("\n");
	assert!(joined.contains("From: alice@example.org"), "{joined}");
	assert!(joined.contains("Subject: hi there"), "{joined}");
	assert!(joined.contains("Reply-To: bob@example.org"), "{joined}");
	assert!(!joined.contains("Authorization"), "{joined}");
	assert!(!joined.contains("Received"), "{joined}");
	assert!(!joined.contains("DKIM-Signature"), "{joined}");
}

#[test]
fn extract_safe_headers_unfolds_continued_subject() {
	let raw = b"From: alice@example.org\nSubject: hello\n world\nReply-To: bob@example.org\n\nbody";
	let kept = extract_safe_headers(raw);
	let subject = kept
		.iter()
		.find(|l| l.starts_with("Subject:"))
		.expect("subject kept");
	assert!(subject.contains("hello world"), "{subject}");
}

#[test]
fn build_request_body_includes_truncated_body() {
	let raw = b"From: a@b\r\nSubject: hi\r\n\r\nabcdefghij";
	let body = build_request_body(4, raw);
	let text = String::from_utf8_lossy(&body);
	assert!(text.contains("From: a@b"), "{text}");
	assert!(text.contains("Subject: hi"), "{text}");
	assert!(text.contains("abcd"), "{text}");
	assert!(!text.contains("efghij"), "{text}");
}

/// The excerpt carries the text part of a multipart message, and none of
/// the attachment: not its file name, not its encoded bytes, and not the
/// headers of the message it encloses.
#[test]
fn build_request_body_sends_the_text_parts_and_nothing_else() {
	let raw = b"From: alice@example.org\r\n\
Subject: hi\r\n\
Content-Type: multipart/mixed; boundary=\"b\"\r\n\
\r\n\
--b\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
\r\n\
hello text part\r\n\
--b\r\n\
Content-Type: application/octet-stream; name=\"secret-name.bin\"\r\n\
Content-Disposition: attachment; filename=\"secret-name.bin\"\r\n\
Content-Transfer-Encoding: base64\r\n\
\r\n\
QVRUQUNITUVOVC1NQVJLRVI=\r\n\
--b\r\n\
Content-Type: message/rfc822\r\n\
\r\n\
X-Inner: inner-header-marker\r\n\
Content-Type: text/plain\r\n\
\r\n\
enclosed-text-marker\r\n\
--b--\r\n";
	let body = build_request_body(16 * 1024, raw);
	let text = String::from_utf8_lossy(&body);
	assert!(text.contains("hello text part"), "{text}");
	assert!(text.contains("From: alice@example.org"), "{text}");
	assert!(!text.contains("secret-name.bin"), "{text}");
	assert!(!text.contains("QVRUQUNITUVOVC1NQVJLRVI="), "{text}");
	assert!(!text.contains("inner-header-marker"), "{text}");
	assert!(!text.contains("enclosed-text-marker"), "{text}");
}

#[test]
fn openai_request_json_uses_provided_model_and_json_object_format() {
	let body = openai_request_json("gpt-test", b"hello");
	let text = String::from_utf8_lossy(&body);
	assert!(text.contains("\"model\":\"gpt-test\""), "{text}");
	assert!(
		text.contains("\"response_format\":{\"type\":\"json_object\"}"),
		"{text}"
	);
	assert!(text.contains("\"temperature\":0"), "{text}");
	assert!(text.contains("hello"), "{text}");
}

/// A header of any size reaches the provider cut to a fixed number of bytes,
/// and all of them together stay under a ceiling, whatever the message holds.
#[test]
fn the_forwarded_headers_are_bounded_one_by_one_and_together() {
	let mut raw = format!("Subject: {}\r\n", "x".repeat(200_000)).into_bytes();
	for _ in 0..50 {
		raw.extend_from_slice(format!("From: {}\r\n", "y".repeat(5_000)).as_bytes());
	}
	raw.extend_from_slice(b"\r\nbody\r\n");
	let kept = extract_safe_headers(&raw);
	assert!(kept.iter().all(|h| h.len() <= 1024), "one header too long");
	let total: usize = kept.iter().map(String::len).sum();
	assert!(total <= 4096 + 1024, "the headers took {total} bytes");
	assert!(kept.iter().any(|h| h.starts_with("Subject: xxx")));
}

/// A folded header is cut inside a character without panicking.
#[test]
fn a_folded_header_is_cut_on_a_character_boundary() {
	let mut raw = b"Subject: start".to_vec();
	for _ in 0..600 {
		raw.extend_from_slice("\r\n \u{e9}\u{e9}".as_bytes());
	}
	raw.extend_from_slice(b"\r\n\r\nbody");
	let kept = extract_safe_headers(&raw);
	assert_eq!(kept.len(), 1);
	assert!(kept[0].len() <= 1024 && kept[0].is_char_boundary(kept[0].len()));
}

#[test]
fn parse_reply_counts_an_extra_field_in_the_verdict_as_a_failure() {
	// The verdict is the strict `{spam, confidence}`: an extra field is not
	// read as a quarantine.
	assert_eq!(
		parse_reply(completion(r#"{"spam":true,"confidence":0.95,"reason":"x"}"#).as_bytes()),
		ConsultOutcome::Failed
	);
}

#[test]
fn parse_reply_counts_prose_or_fenced_json_as_a_failure() {
	for content in [
		r#"Sure: {"spam":true,"confidence":0.95}"#,
		"```json\n{\"spam\":true,\"confidence\":0.95}\n```",
	] {
		assert_eq!(
			parse_reply(completion(content).as_bytes()),
			ConsultOutcome::Failed,
			"{content}"
		);
	}
}

#[test]
fn parse_reply_quarantines_exactly_at_the_bar_and_accepts_just_below() {
	assert_eq!(
		parse_reply(completion(r#"{"spam":true,"confidence":0.8}"#).as_bytes()),
		ConsultOutcome::Verdict(HookVerdict::Quarantine)
	);
	assert_eq!(
		parse_reply(completion(r#"{"spam":true,"confidence":0.7999}"#).as_bytes()),
		ConsultOutcome::Verdict(HookVerdict::Accept)
	);
}

/// An attachment whose type is text is still an attachment, and the text of
/// a message it encloses is not part of this message's text.
#[test]
fn body_text_leaves_out_a_text_attachment_and_an_enclosed_message_body() {
	let raw = b"From: alice@example.org\r\n\
Content-Type: multipart/mixed; boundary=\"b\"\r\n\
\r\n\
--b\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
\r\n\
visible text\r\n\
--b\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
Content-Disposition: attachment; filename=\"notes.txt\"\r\n\
\r\n\
ATTACHMENTMARK\r\n\
--b\r\n\
Content-Type: message/rfc822\r\n\
\r\n\
Content-Type: text/plain\r\n\
\r\n\
NESTEDMARK\r\n\
--b--\r\n";
	let excerpt = body_text(raw, 16 * 1024);
	assert!(excerpt.contains("visible text"), "{excerpt}");
	assert!(!excerpt.contains("ATTACHMENTMARK"), "{excerpt}");
	assert!(!excerpt.contains("NESTEDMARK"), "{excerpt}");
}

/// An HTML-only message reads as text: tags and script text are not shown.
#[test]
fn body_text_shows_an_html_only_message_as_text() {
	let raw = b"From: alice@example.org\r\n\
Content-Type: text/html; charset=utf-8\r\n\
\r\n\
<p>Hola <b>mundo</b></p><script>x()</script>\r\n";
	let excerpt = body_text(raw, 16 * 1024);
	assert!(excerpt.contains("Hola mundo"), "{excerpt}");
	assert!(!excerpt.contains('<'), "{excerpt}");
	assert!(!excerpt.contains("x()"), "{excerpt}");
}

/// A cut that would split a two-byte character backs up to its start.
#[test]
fn body_text_cut_on_a_multibyte_character_keeps_whole_characters() {
	let raw = format!(
		"From: alice@example.org\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{}",
		"\u{f1}".repeat(100)
	);
	assert_eq!(body_text(raw.as_bytes(), 5), "\u{f1}\u{f1}");
}
