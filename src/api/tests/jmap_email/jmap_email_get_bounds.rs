//! `Email/get` answers a call as a whole: the body text of all its messages
//! shares one budget of 8 MiB, a value the budget has no room for is cut and
//! marked `isTruncated`, and every id is answered from the mailbox that holds
//! it, in the order the ids were asked, and a repeated id gets the same answer
//! in each place.

use super::base::{TOKEN, request_with_body, test_state};
use super::router;
use axum::http::StatusCode;
use serde_json::{Value, json};

/// The body text one call returns at most, across all its messages.
const CALL_BUDGET: usize = 8 * 1024 * 1024;

/// The text body of each stored message: two of them do not both fit.
const BODY: usize = 6 * 1024 * 1024;

/// Store `raw` as the message `id` of `mailbox` (`INBOX` or a folder).
fn write_message(dir: &std::path::Path, mailbox: &str, id: uuid::Uuid, raw: &[u8]) {
	let folder = if mailbox == "INBOX" {
		dir.join("accounts/alice/new")
	} else {
		dir.join("accounts/alice/folders").join(mailbox).join("new")
	};
	std::fs::create_dir_all(&folder).expect("mkdir");
	std::fs::write(folder.join(format!("{id}.eml")), raw).expect("write");
}

/// One `Email/get` call with `args`, as `alice`'s token.
async fn get(dir: &std::path::Path, args: Value) -> Value {
	let app = router(test_state(dir, 0));
	let req = json!({ "methodCalls": [["Email/get", args, "c1"]] });
	let (status, body) =
		request_with_body(&app, "POST", "/jmap/api", Some(TOKEN.as_str()), Some(req)).await;
	assert_eq!(status, StatusCode::OK, "{body}");
	body["methodResponses"][0].clone()
}

#[tokio::test]
async fn email_get_bounds_the_body_text_of_one_call_across_messages() {
	let dir = tempfile::tempdir().expect("tempdir");
	let first = uuid::Uuid::now_v7();
	let second = uuid::Uuid::now_v7();
	let text = "a".repeat(BODY);
	let raw = format!("Content-Type: text/plain; charset=utf-8\r\n\r\n{text}");
	for id in [first, second] {
		write_message(dir.path(), "INBOX", id, raw.as_bytes());
	}

	// No `maxBodyValueBytes`: the client asks for the whole text of both.
	let reply = get(
		dir.path(),
		json!({
			"accountId": "alice",
			"ids": [first.to_string(), second.to_string()],
			"fetchAllBodyValues": true,
		}),
	)
	.await;
	let list = reply[1]["list"].as_array().expect("list");
	assert_eq!(list.len(), 2, "{reply}");

	// The first message fits the budget whole; the second gets what is left.
	let whole = &list[0]["bodyValues"]["0"];
	assert_eq!(whole["value"].as_str().map(str::len), Some(BODY), "{reply}");
	assert_eq!(whole["isTruncated"], false, "{reply}");
	let cut = &list[1]["bodyValues"]["0"];
	assert_eq!(
		cut["value"].as_str().map(str::len),
		Some(CALL_BUDGET - BODY),
		"{reply}"
	);
	assert_eq!(cut["isTruncated"], true, "{reply}");
	let total: usize = list
		.iter()
		.filter_map(|email| email["bodyValues"]["0"]["value"].as_str())
		.map(str::len)
		.sum();
	assert!(
		total <= CALL_BUDGET,
		"the call returned {total} body octets"
	);
}

/// Ids spread over three mailboxes, plus one unknown, come back each with the
/// mailbox that holds it. This pins the wire answer only: it does not count
/// how often a mailbox is opened.
#[tokio::test]
async fn email_get_answers_each_id_with_the_mailbox_that_holds_it() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut ids = Vec::new();
	for mailbox in ["INBOX", "Sent", "Archive"] {
		if mailbox != "INBOX" {
			crate::imap::mailbox::create(dir.path(), "alice", mailbox).expect("create");
		}
		let id = uuid::Uuid::now_v7();
		let raw = format!("Subject: {mailbox}\r\n\r\nbody of {mailbox}\r\n");
		write_message(dir.path(), mailbox, id, raw.as_bytes());
		ids.push((id.to_string(), mailbox));
	}
	let unknown = uuid::Uuid::now_v7().to_string();

	let mut asked: Vec<String> = ids.iter().map(|(id, _)| id.clone()).collect();
	asked.push(unknown.clone());
	let reply = get(dir.path(), json!({ "accountId": "alice", "ids": asked })).await;

	let list = reply[1]["list"].as_array().expect("list");
	assert_eq!(list.len(), ids.len(), "{reply}");
	for (email, (id, mailbox)) in list.iter().zip(&ids) {
		assert_eq!(email["id"], *id, "{reply}");
		assert_eq!(email["mailboxIds"], json!({ *mailbox: true }), "{reply}");
	}
	assert_eq!(reply[1]["notFound"], json!([unknown]), "{reply}");
}

#[tokio::test]
async fn email_get_answers_a_repeated_id_the_same_way_in_each_place() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = uuid::Uuid::now_v7();
	let text = "a".repeat(BODY);
	let raw = format!("Content-Type: text/plain; charset=utf-8\r\n\r\n{text}");
	write_message(dir.path(), "INBOX", id, raw.as_bytes());

	// The same message twice: the second place is a copy of the first, and
	// the call's budget is charged once for it.
	let reply = get(
		dir.path(),
		json!({
			"accountId": "alice",
			"ids": [id.to_string(), id.to_string()],
			"fetchAllBodyValues": true,
		}),
	)
	.await;
	let list = reply[1]["list"].as_array().expect("list");
	assert_eq!(list.len(), 2, "{reply}");
	assert_eq!(list[0], list[1], "{reply}");
	let whole = &list[1]["bodyValues"]["0"];
	assert_eq!(whole["value"].as_str().map(str::len), Some(BODY), "{reply}");
	assert_eq!(whole["isTruncated"], false, "{reply}");
}
