use super::mime_structure::email;
use crate::api::jmap::objects::message_ids::message_ids;
use serde_json::{Value, json};

#[test]
fn threading_reply_lists_ids_without_angle_brackets() {
	let raw = b"Message-ID: <reply-4@example.org>\r\nIn-Reply-To: <thread-3@example.org>\r\nReferences: <thread-1@example.org>\r\n <thread-2@example.org> <thread-3@example.org>\r\n\r\nHi";
	let email = email(raw);
	assert_eq!(
		email["messageId"],
		json!(["reply-4@example.org"]),
		"messageId must not carry angle brackets"
	);
	assert_eq!(
		email["inReplyTo"],
		json!(["thread-3@example.org"]),
		"inReplyTo must list the id without angle brackets"
	);
	assert_eq!(
		email["references"],
		json!([
			"thread-1@example.org",
			"thread-2@example.org",
			"thread-3@example.org"
		]),
		"references must keep every id in order, including a folded line"
	);
}

#[test]
fn threading_message_without_the_headers_has_null_ids() {
	let email = email(b"Subject: alone\r\n\r\nHi");
	for property in ["messageId", "inReplyTo", "references"] {
		assert_eq!(
			email[property],
			Value::Null,
			"{property} must be null when the header is absent"
		);
	}
}

#[test]
fn threading_header_without_a_valid_id_is_null() {
	let raw =
		b"Message-ID: not-an-id\r\nIn-Reply-To: <>\r\nReferences: <a b@example.org>\r\n\r\nHi";
	let email = email(raw);
	for property in ["messageId", "inReplyTo", "references"] {
		assert_eq!(
			email[property],
			Value::Null,
			"{property} must be null when the header holds no valid id"
		);
	}
}

#[test]
fn threading_ids_skip_comments_and_invalid_entries() {
	assert_eq!(
		message_ids(Some("(old) <a@b> junk <c d@e> <f@g>")),
		json!(["a@b", "f@g"]),
		"only valid bracketed ids are returned"
	);
	assert_eq!(
		message_ids(Some("<broken <a@b>")),
		json!(["a@b"]),
		"a stray opening bracket must not swallow the next id"
	);
}
