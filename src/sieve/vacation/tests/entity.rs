use super::super::entity::parse;
use super::*;
use std::time::UNIX_EPOCH;

#[test]
fn a_plain_reason_is_not_an_entity() {
	assert!(parse("I am away until Monday.").is_none());
	assert!(parse("Content-Type: text/plain\r\nno blank line").is_none());
	assert!(parse("\r\nbody after an empty first line").is_none());
}

#[test]
fn only_the_five_kept_fields_are_copied_and_the_body_follows() {
	let entity = parse(
		"Subject: hi\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: 7bit\r\nX-Other: no\r\n\r\n<p>Away</p>",
	)
	.expect("an entity");
	assert_eq!(
		entity.headers,
		vec![
			"Content-Type: text/html; charset=utf-8".to_string(),
			"Content-Transfer-Encoding: 7bit".to_string(),
		]
	);
	assert_eq!(entity.body, "<p>Away</p>");
}

#[test]
fn a_kept_field_given_twice_is_not_an_entity() {
	assert!(parse("Content-Type: text/plain\r\ncontent-type: text/html\r\n\r\nbody").is_none());
}

#[test]
fn a_field_not_kept_may_repeat() {
	let entity = parse("X-Other: a\r\nX-Other: b\r\nContent-Type: text/html\r\n\r\n<p>Away</p>")
		.expect("an entity");
	assert_eq!(entity.headers, vec!["Content-Type: text/html".to_string()]);
	assert_eq!(entity.body, "<p>Away</p>");
}

#[test]
fn a_folded_field_is_one_line() {
	let entity = parse("Content-Type: multipart/alternative;\r\n boundary=\"x\"\r\n\r\nbody")
		.expect("an entity");
	assert_eq!(
		entity.headers,
		vec!["Content-Type: multipart/alternative; boundary=\"x\"".to_string()]
	);
}

#[test]
fn a_line_over_998_octets_or_with_a_control_character_is_not_an_entity() {
	let long = format!(
		"Content-Type: text/plain; x={}\r\n\r\nbody",
		"a".repeat(990)
	);
	assert!(parse(&long).is_none());
	assert!(parse("Content-Type: text/plain\u{1}\r\n\r\nbody").is_none());
	assert!(parse(" continues nothing\r\n\r\nbody").is_none());
}

#[test]
fn the_reply_carries_the_entity_headers_and_its_body() {
	let entity =
		parse("Content-Type: text/html; charset=utf-8\r\n\r\n<p>Away</p>").expect("an entity");
	let vacation = Vacation {
		reason: &entity.body,
		subject: None,
		from: None,
		from_name: None,
		user_address: "alice@example.org",
		html_body: None,
		entity_headers: Some(&entity.headers),
	};
	let reply = build_response(
		&vacation,
		"bob@example.net",
		&Original::default(),
		UNIX_EPOCH,
	)
	.expect("a reply");
	let text = String::from_utf8(reply.data).expect("utf-8");
	assert!(
		text.contains("\r\nContent-Type: text/html; charset=utf-8\r\n"),
		"{text}"
	);
	assert!(text.contains("\r\n\r\n<p>Away</p>"), "{text}");
	assert!(!text.contains("text/plain"), "{text}");
}

#[test]
fn a_body_line_over_998_octets_is_plain_text_and_the_reply_folds_it() {
	let reason = format!("Content-Type: text/plain\r\n\r\n{}", "a".repeat(2000));
	assert!(parse(&reason).is_none());
	let vacation = Vacation {
		reason: &reason,
		subject: None,
		from: None,
		from_name: None,
		user_address: "alice@example.org",
		html_body: None,
		entity_headers: None,
	};
	let reply = build_response(
		&vacation,
		"bob@example.net",
		&Original::default(),
		UNIX_EPOCH,
	)
	.expect("a reply");
	let text = String::from_utf8(reply.data).expect("utf-8");
	let longest = text.split("\r\n").map(str::len).max().unwrap_or(0);
	assert!(longest <= 998, "a line of {longest} octets: {text}");
	let (_, body) = text.split_once("\r\n\r\n").expect("a header block");
	let (_, body) = body
		.split_once("\r\n\r\n")
		.expect("the reason's header block");
	let body = body.replace("=\r\n", "");
	assert_eq!(body.matches('a').count(), 2000, "{text}");
}

#[test]
fn a_from_address_with_a_line_break_cannot_add_a_header() {
	let vacation = Vacation {
		reason: "I am away.",
		subject: None,
		from: Some("bob@example.net\r\nBcc: x@example.org"),
		from_name: None,
		user_address: "alice@example.org",
		html_body: None,
		entity_headers: None,
	};
	let reply = build_response(
		&vacation,
		"carol@example.net",
		&Original::default(),
		UNIX_EPOCH,
	)
	.expect("a reply");
	let text = String::from_utf8(reply.data).expect("utf-8");
	assert!(!text.lines().any(|line| line.starts_with("Bcc:")), "{text}");
}
