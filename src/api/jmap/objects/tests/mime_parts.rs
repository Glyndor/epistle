use super::mime_structure::ID;
use crate::api::Principal;
use crate::api::tests::base::test_state;
use serde_json::json;

/// A `multipart/mixed` message of `parts` empty parts, the last of which is
/// followed by a closing boundary and a line of its own.
fn flat_message(parts: usize) -> Vec<u8> {
	let mut raw = String::from("Content-Type: multipart/mixed; boundary=b\r\n\r\n");
	for _ in 0..parts {
		raw.push_str("--b\r\n\r\n\r\n");
	}
	raw.push_str("--b--\r\n");
	raw.into_bytes()
}

#[test]
fn a_message_past_the_part_cap_keeps_the_tail_in_one_opaque_part() {
	let raw = flat_message(100_000);
	let email = super::mime::email_body(ID, &raw, &json!({"fetchAllBodyValues":true}), &mut {
		usize::MAX
	});
	let parts = email["bodyStructure"]["subParts"]
		.as_array()
		.expect("subParts");
	assert!(
		parts.len() <= crate::util::mail_parser::MAX_PARTS,
		"at most the part cap is materialised, got {}",
		parts.len()
	);
	assert!(
		email["textBody"].as_array().expect("textBody").len()
			<= crate::util::mail_parser::MAX_PARTS,
		"textBody is bounded by the part cap"
	);
	assert!(
		email["htmlBody"].as_array().expect("htmlBody").len()
			<= crate::util::mail_parser::MAX_PARTS,
		"htmlBody is bounded by the part cap"
	);
	let last = parts.last().expect("the last materialised part");
	assert_eq!(
		last["type"], "application/octet-stream",
		"the part that holds the rest of the message is opaque"
	);
	let index = last["partId"].as_str().expect("partId of the opaque part");
	let (media_type, octets) =
		super::mime::part_blob(&raw, index).expect("the opaque part downloads");
	assert_eq!(media_type, "application/octet-stream");
	assert!(
		octets.windows(5).any(|window| window == b"--b--"),
		"the opaque part holds the rest of the message, including the closing boundary"
	);
}

#[test]
fn a_cut_inside_a_nested_multipart_keeps_the_tail_in_that_part() {
	// The cap falls on the first child of a multipart, so the parser flags
	// that multipart, which is then the part holding the rest of the message.
	let mut raw = String::from("Content-Type: multipart/mixed; boundary=b\r\n\r\n");
	for _ in 0..9_998 {
		raw.push_str("--b\r\n\r\n\r\n");
	}
	raw.push_str(
		"--b\r\nContent-Type: multipart/alternative; boundary=c\r\n\r\n--c\r\n\r\nx\r\n--c--\r\n",
	);
	for _ in 0..100 {
		raw.push_str("--b\r\n\r\n\r\n");
	}
	raw.push_str("--b--\r\n");
	let raw = raw.into_bytes();
	let email = super::mime::email_body(ID, &raw, &json!({}), &mut { usize::MAX });
	let parts = email["bodyStructure"]["subParts"]
		.as_array()
		.expect("subParts");
	assert!(
		parts.len() <= crate::util::mail_parser::MAX_PARTS,
		"at most the part cap is materialised, got {}",
		parts.len()
	);
	let last = parts.last().expect("the last materialised part");
	assert_eq!(
		last["type"], "application/octet-stream",
		"the multipart that holds the rest of the message is one opaque part"
	);
	let index = last["partId"].as_str().expect("partId of the opaque part");
	let (_, octets) = super::mime::part_blob(&raw, index).expect("the opaque part downloads");
	assert!(
		octets.ends_with(b"--b--\r\n"),
		"the opaque part holds the bytes up to the closing boundary of the message"
	);
}

#[test]
fn an_email_get_without_a_body_property_builds_no_mime_part() {
	let dir = tempfile::tempdir().expect("tempdir");
	let inbox = dir.path().join("accounts/alice/new");
	std::fs::create_dir_all(&inbox).expect("inbox");
	std::fs::write(inbox.join(format!("{ID}.eml")), flat_message(1_000)).expect("message");
	let crypto = crate::storage::MessageCrypto::disabled();
	super::mime::take_built_parts();
	let get = |args| {
		super::find_emails(dir.path(), "alice", &[ID.to_string()], &crypto, &args)
			.pop()
			.flatten()
	};
	let subject_only = get(json!({"properties":["subject"]})).expect("the message is found");
	assert_eq!(
		super::mime::take_built_parts(),
		0,
		"a request for no body property must not build any MIME part"
	);
	assert!(
		subject_only.get("textBody").is_none(),
		"no body property is returned when none was asked for"
	);
	let all = get(json!({})).expect("the message is found");
	assert!(
		super::mime::take_built_parts() > 0,
		"a request for every property builds the MIME tree"
	);
	assert!(all["textBody"].is_array(), "textBody is returned");
}

#[test]
fn thread_get_checks_existence_without_building_the_mime_tree() {
	let dir = tempfile::tempdir().expect("tempdir");
	let inbox = dir.path().join("accounts/alice/new");
	std::fs::create_dir_all(&inbox).expect("inbox");
	std::fs::write(inbox.join(format!("{ID}.eml")), flat_message(1_000)).expect("message");
	let state = test_state(dir.path(), 0);
	super::mime::take_built_parts();
	let response = super::super::super::state::thread_get(
		&state,
		&Principal::unrestricted(),
		&json!({"accountId":"alice","ids":[ID]}),
		"c",
	);
	assert_eq!(
		response[1]["list"][0]["id"], ID,
		"the existing message is found"
	);
	assert_eq!(
		super::mime::take_built_parts(),
		0,
		"an existence check must not build any MIME part"
	);
}

#[test]
fn the_preview_is_the_first_256_characters_of_the_text_parts() {
	let long = "a".repeat(300);
	let raw = format!(
		"Content-Type: multipart/mixed; boundary=b\r\n\r\n\
		--b\r\nContent-Type: text/plain\r\n\r\n{long}\r\n\
		--b\r\nContent-Type: text/plain\r\n\r\nsecond\r\n--b--\r\n"
	);
	assert_eq!(super::mime::preview_of(raw.as_bytes()), "a".repeat(256));
}

#[test]
fn the_preview_ends_a_piece_at_a_space_when_the_next_one_is_cut() {
	let long = "x".repeat(255);
	let raw = format!(
		"Content-Type: multipart/mixed; boundary=b\r\n\r\n\
		--b\r\nContent-Type: text/plain\r\n\r\n{long}\r\n\
		--b\r\nContent-Type: text/plain\r\n\r\nyz\r\n--b--\r\n"
	);
	assert_eq!(super::mime::preview_of(raw.as_bytes()), format!("{long} "));
}

#[test]
fn the_preview_skips_a_blank_piece_without_a_double_space() {
	let raw = "Content-Type: multipart/mixed; boundary=b\r\n\r\n\
		--b\r\nContent-Type: text/plain\r\n\r\na\r\n\
		--b\r\nContent-Type: text/plain\r\n\r\n   \r\n\
		--b\r\nContent-Type: text/plain\r\n\r\nb\r\n--b--\r\n";
	assert_eq!(super::mime::preview_of(raw.as_bytes()), "a b");
}

#[test]
fn a_repeated_id_is_answered_from_one_object_and_its_body_is_charged_once() {
	let dir = tempfile::tempdir().expect("tempdir");
	let inbox = dir.path().join("accounts/alice/new");
	std::fs::create_dir_all(&inbox).expect("inbox");
	// A body of 10,010,000 octets, more than the whole body budget of one call
	// (8 MiB), so a second build of it would come out differently.
	let body = format!("{}\r\n", "a".repeat(76)).repeat(130_000);
	std::fs::write(
		inbox.join(format!("{ID}.eml")),
		format!("Subject: big\r\n\r\n{body}"),
	)
	.expect("message");
	let crypto = crate::storage::MessageCrypto::disabled();
	let args = json!({"properties": ["textBody", "bodyValues"]});
	let answers = super::find_emails(
		dir.path(),
		"alice",
		&[ID.to_string(), ID.to_string()],
		&crypto,
		&args,
	);
	let first = answers[0].as_ref().expect("the first place is answered");
	let second = answers[1].as_ref().expect("the second place is answered");
	assert_eq!(first, second, "both places hold the same object");
}

#[test]
fn a_quoted_printable_holder_downloads_the_raw_tail() {
	// The 10000th part is a quoted-printable leaf, so the parser stops after
	// it and that leaf holds the rest of the message. Its soft line break and
	// its trailing spaces belong to the raw tail and come back unchanged.
	let mut raw = String::from("Content-Type: multipart/mixed; boundary=b\r\n\r\n");
	for _ in 0..9_998 {
		raw.push_str("--b\r\n\r\n\r\n");
	}
	raw.push_str(
		"--b\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nqp=\r\nbody  \r\nend\r\n",
	);
	raw.push_str("--b\r\n\r\nafter=\r\nmore \r\n--b--\r\n");
	let raw = raw.into_bytes();
	let start = raw
		.windows(3)
		.position(|window| window == b"qp=")
		.expect("the holder body");
	let (media_type, octets) = super::mime::part_blob(&raw, "9999").expect("the holder downloads");
	assert_eq!(media_type, "application/octet-stream");
	assert!(
		octets == raw[start..],
		"the holder downloads the raw octets from its body to the end of the message"
	);
}

#[test]
fn a_cut_after_a_nested_multipart_lists_the_parts_before_it_and_the_rest_as_one_leaf() {
	let mut raw = String::from("Content-Type: multipart/mixed; boundary=b\r\n\r\n");
	for _ in 0..9_997 {
		raw.push_str("--b\r\nContent-Type: text/plain\r\n\r\nhello\r\n");
	}
	raw.push_str(
		"--b\r\nContent-Type: multipart/mixed; boundary=c\r\n\r\n--c\r\n\r\ninner\r\n--c--\r\n",
	);
	raw.push_str("--b\r\n\r\nlast\r\n--b--\r\n");
	let raw = raw.into_bytes();
	let email = super::mime::email_body(ID, &raw, &json!({}), &mut { usize::MAX });
	let parts = email["bodyStructure"]["subParts"]
		.as_array()
		.expect("subParts");
	assert_eq!(
		parts.len(),
		9_999,
		"the leaves before the cut, the nested multipart and the rest of the message"
	);
	assert_eq!(
		parts[9_997]["type"], "multipart/mixed",
		"the nested multipart before the cut stays a multipart"
	);
	let last = parts.last().expect("the rest of the message");
	assert_eq!(last["type"], "application/octet-stream");
	assert_eq!(
		last["partId"], "0",
		"the rest is downloaded through the holder's index"
	);
	assert_eq!(email["hasAttachment"], true);
	let text = email["textBody"].as_array().expect("textBody");
	assert_eq!(
		text.len(),
		9_998,
		"the text leaves before the cut keep their bodies"
	);
	assert_eq!(text[0]["partId"], "1");
	let (media_type, octets) =
		super::mime::part_blob(&raw, "0").expect("the rest of the message downloads");
	assert_eq!(media_type, "application/octet-stream");
	assert!(
		octets.ends_with(b"--b--\r\n") && String::from_utf8_lossy(&octets).contains("last"),
		"the rest of the message holds the last part and the closing boundary"
	);
	assert!(
		raw.ends_with(&octets),
		"the rest of the message is the tail of the raw message"
	);
}
