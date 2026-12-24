//! RFC 2047 encoded-word behaviour in IMAP SEARCH and SORT.

use super::*;

/// `SEARCH SUBJECT <text>` matches the DECODED subject, so a search for
/// `hola` hits a message whose `Subject:` is the B-encoded `¡Hola!`.
/// The raw header value (`=?UTF-8?B?...?=`) does not contain the
/// substring `hola`; only the decoded form does.
#[test]
fn search_subject_matches_decoded_subject() {
	let dir = tempfile::tempdir().expect("tempdir");
	// B-encoded `¡Hola!`.
	deliver(
		dir.path(),
		b"Subject: =?UTF-8?B?wqFIb2xhIQ==?=\r\n\r\nbody\r\n",
	);
	deliver(dir.path(), b"Subject: project plan\r\n\r\nbody\r\n");
	let mut session = logged_in(dir.path());
	session.command_line("a2 SELECT INBOX");

	let response = text(&session.command_line("a3 SEARCH SUBJECT \"hola\""));
	assert!(
		response.contains("* SEARCH 1\r\n"),
		"SEARCH SUBJECT \"hola\" must hit the encoded subject: {response}"
	);
	let response = text(&session.command_line("a4 SEARCH SUBJECT \"ola\""));
	assert!(
		response.contains("* SEARCH 1\r\n"),
		"SEARCH SUBJECT \"ola\" must also hit the encoded subject: {response}"
	);
}

/// The accented name must match only after decoding, with a nonmatching
/// sender alongside it to rule out unconditional acceptance.
#[test]
fn search_from_matches_decoded_display_name() {
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(
		dir.path(),
		b"From: =?UTF-8?Q?Jos=C3=A9?= <sender@example.org>\r\n\r\nbody\r\n",
	);
	deliver(
		dir.path(),
		b"From: Other <other@example.org>\r\n\r\nbody\r\n",
	);
	let mut session = logged_in(dir.path());
	session.command_line("a2 SELECT INBOX");

	let response = text(&session.command_line("a3 SEARCH FROM \"josé\""));
	assert!(
		response.contains("* SEARCH 1\r\n"),
		"SEARCH FROM must hit the decoded display name: {response}"
	);
	let response = text(&session.command_line("a4 SEARCH FROM \"josè\""));
	assert!(
		response.contains("* SEARCH\r\n"),
		"different accented name must not match: {response}"
	);
}

/// `SORT (SUBJECT)` orders by the DECODED subject. The two messages below
/// share a base subject (`project`), one in B-encoded form and one
/// literal; both decode to the same string and the sort ranks them
/// together with the same key. With the bug, the raw `=?UTF-8?B?...?=` is
/// lexicographically smaller than `Re:` and the order flips.
#[test]
fn sort_subject_orders_by_decoded_subject() {
	let dir = tempfile::tempdir().expect("tempdir");
	// Decoded: "Re: project" (literal first, encoded second so the raw
	// and decoded orderings diverge).
	deliver(dir.path(), b"Subject: Re: project\r\n\r\nbody\r\n");
	deliver(
		dir.path(),
		b"Subject: =?UTF-8?B?UmU6IHByb2plY3Q=?=\r\n\r\nbody\r\n",
	);
	let mut session = logged_in(dir.path());
	session.command_line("a2 SELECT INBOX");

	let response = text(&session.command_line("a3 SORT (SUBJECT) UTF-8 ALL"));
	// Both messages decode to the base subject `project`, so when the
	// secondary tie-break is sequence number the order is `1 2`. When
	// the sort uses the raw header, the encoded form starts with `=?`
	// and sorts before the literal `Re:`, putting the encoded message
	// (sequence 2) first.
	assert!(
		response.contains("* SORT 1 2"),
		"SORT (SUBJECT) must rank by decoded base subject: {response}"
	);
}

#[test]
fn search_finds_folded_subject_continuation() {
	let dir = tempfile::tempdir().expect("tempdir");
	let subject = format!("{}tailneedle", "é".repeat(30));
	let encoded = crate::util::encoded_word::encode(&subject);
	deliver(
		dir.path(),
		format!("Subject: {encoded}\r\n\r\nbody\r\n").as_bytes(),
	);
	deliver(dir.path(), b"Subject: other\r\n\r\ntailneedle\r\n");
	let mut session = logged_in(dir.path());
	session.command_line("a2 SELECT INBOX");
	let response = text(&session.command_line("a3 SEARCH SUBJECT tailneedle"));
	assert!(
		response.contains("* SEARCH 1\r\n"),
		"folded subject search missed continuation: {response}"
	);
}

#[test]
fn sort_uses_folded_subject_continuation() {
	let dir = tempfile::tempdir().expect("tempdir");
	for suffix in ["z", "a"] {
		let subject = format!("{}{}", "é".repeat(30), suffix);
		let encoded = crate::util::encoded_word::encode(&subject);
		deliver(
			dir.path(),
			format!("Subject: {encoded}\r\n\r\nbody\r\n").as_bytes(),
		);
	}
	let mut session = logged_in(dir.path());
	session.command_line("a2 SELECT INBOX");
	let response = text(&session.command_line("a3 SORT (SUBJECT) UTF-8 ALL"));
	assert!(
		response.contains("* SORT 2 1\r\n"),
		"folded subject sort ignored continuation: {response}"
	);
}

#[test]
fn sort_subject_normalizes_plain_and_encoded_case() {
	for prefix in ["", "Re: ", "Fwd: "] {
		let dir = tempfile::tempdir().expect("tempdir");
		for subject in [
			format!("{prefix}apple"),
			format!("{prefix}Banana"),
			format!("=?UTF-8?Q?{}Apricot?=", prefix.replace(' ', "_")),
			format!("=?UTF-8?Q?{}blueberry?=", prefix.replace(' ', "_")),
		] {
			deliver(
				dir.path(),
				format!("Subject: {subject}\r\n\r\nbody\r\n").as_bytes(),
			);
		}
		let mut session = logged_in(dir.path());
		session.command_line("a2 SELECT INBOX");
		let response = text(&session.command_line("a3 SORT (SUBJECT) UTF-8 ALL"));
		assert!(
			response.contains("* SORT 1 3 2 4\r\n"),
			"subject case changed ordering: {response}"
		);
	}
}

#[test]
fn search_matches_decoded_utf8_transfer_encodings() {
	for (encoding, body) in [("base64", "Y2Fmw6k="), ("quoted-printable", "caf=C3=A9")] {
		let dir = tempfile::tempdir().expect("tempdir");
		deliver(
			dir.path(),
			format!(
				"Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: {encoding}\r\n\r\n{body}\r\n"
			)
			.as_bytes(),
		);
		let mut session = logged_in(dir.path());
		session.command_line("a2 SELECT INBOX");

		for (command, expected) in [
			("a3 SEARCH BODY \"café\"", "* SEARCH 1\r\n"),
			("a4 SEARCH TEXT \"café\"", "* SEARCH 1\r\n"),
			("a5 SEARCH BODY \"cafè\"", "* SEARCH\r\n"),
		] {
			assert!(text(&session.command_line(command)).contains(expected));
		}
	}
}

#[test]
fn search_matches_decoded_legacy_charset_and_case() {
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(
		dir.path(),
		b"Content-Type: text/plain; charset=iso-8859-1\r\n\r\ncaf\xe9\r\n",
	);
	deliver(dir.path(), b"\r\n\xc3\x81RBOL\r\n");
	deliver(
		dir.path(),
		b"Subject: =?UTF-8?B?w6FyYm9s?=\r\n\r\nplain\r\n",
	);
	let mut session = logged_in(dir.path());
	session.command_line("a2 SELECT INBOX");

	assert!(text(&session.command_line("a3 SEARCH BODY \"café\"")).contains("* SEARCH 1\r\n"));
	assert!(text(&session.command_line("a4 SEARCH BODY \"árbol\"")).contains("* SEARCH 2\r\n"));
	assert!(text(&session.command_line("a5 SEARCH SUBJECT \"ÁRBOL\"")).contains("* SEARCH 3\r\n"));
}

#[test]
fn search_text_includes_decoded_subject_but_body_does_not() {
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(
		dir.path(),
		b"Subject: =?utf-8?B?RmFjdHVyYQ==?=\r\n\r\nplain\r\n",
	);
	let mut session = logged_in(dir.path());
	session.command_line("a2 SELECT INBOX");

	assert!(text(&session.command_line("a3 SEARCH TEXT \"factura\"")).contains("* SEARCH 1\r\n"));
	assert!(text(&session.command_line("a4 SEARCH BODY \"factura\"")).contains("* SEARCH\r\n"));
}

#[test]
fn search_text_matches_attachment_filename() {
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(
		dir.path(),
		b"Content-Type: multipart/mixed; boundary=part\r\n\r\n--part\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=\"report.pdf\"\r\n\r\nfile\r\n--part--\r\n",
	);
	let mut session = logged_in(dir.path());
	session.command_line("a2 SELECT INBOX");

	assert!(
		text(&session.command_line("a3 SEARCH TEXT \"report.pdf\"")).contains("* SEARCH 1\r\n")
	);
}

#[test]
fn search_matches_quoted_printable_soft_break() {
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(
		dir.path(),
		b"Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nmens=\r\naje\r\n",
	);
	let mut session = logged_in(dir.path());
	session.command_line("a2 SELECT INBOX");

	assert!(text(&session.command_line("a3 SEARCH BODY \"mensaje\"")).contains("* SEARCH 1\r\n"));
}

#[test]
fn search_body_stops_at_decoded_header_blank_line() {
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(
		dir.path(),
		b"Subject: =?UTF-8?B?YQ0KDQpiZWxvdw==?=\r\n\r\nplain\r\n",
	);
	let mut session = logged_in(dir.path());
	session.command_line("a2 SELECT INBOX");

	assert!(text(&session.command_line("a3 SEARCH BODY \"below\"")).contains("* SEARCH\r\n"));
	assert!(text(&session.command_line("a4 SEARCH TEXT \"below\"")).contains("* SEARCH 1\r\n"));
}

#[test]
fn search_keeps_valid_text_before_damaged_byte() {
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(
		dir.path(),
		b"Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\ncaf=C3=A9 =FF end\r\n",
	);
	let mut session = logged_in(dir.path());
	session.command_line("a2 SELECT INBOX");

	assert!(text(&session.command_line("a3 SEARCH BODY \"café\"")).contains("* SEARCH 1\r\n"));
}

#[test]
fn search_body_still_matches_stored_transfer_encoding() {
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(
		dir.path(),
		b"Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\nY2Fmw6k=\r\n",
	);
	let mut session = logged_in(dir.path());
	session.command_line("a2 SELECT INBOX");

	assert!(text(&session.command_line("a3 SEARCH BODY \"Y2Fmw6k=\"")).contains("* SEARCH 1\r\n"));
}

/// A header block ended by LF alone still decodes: the encoded subject is
/// found by TEXT, and BODY starts after the blank line only.
#[test]
fn search_reads_a_lf_only_message_with_an_encoded_subject() {
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), b"Subject: =?UTF-8?B?wqFIb2xhIQ==?=\n\nplain\n");
	let mut session = logged_in(dir.path());
	session.command_line("a2 SELECT INBOX");

	assert!(text(&session.command_line("a3 SEARCH TEXT \"hola\"")).contains("* SEARCH 1\r\n"));
	assert!(text(&session.command_line("a4 SEARCH BODY \"hola\"")).contains("* SEARCH\r\n"));
	assert!(text(&session.command_line("a5 SEARCH BODY \"plain\"")).contains("* SEARCH 1\r\n"));
}

/// Two encoded words folded onto separate lines of one Subject are joined
/// when decoded, so a search across the join finds the message.
#[test]
fn search_text_joins_folded_encoded_words_in_the_subject() {
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(
		dir.path(),
		b"Subject: =?utf-8?Q?foo?=\r\n =?utf-8?Q?bar?=\r\n\r\nbody\r\n",
	);
	let mut session = logged_in(dir.path());
	session.command_line("a2 SELECT INBOX");

	assert!(text(&session.command_line("a3 SEARCH TEXT \"foobar\"")).contains("* SEARCH 1\r\n"));
}

/// A text/plain part under 200 nested multipart/mixed levels, each with its
/// own boundary, does not stop the search: it completes with a tagged OK
/// and the base64 text of the part is found by TEXT.
#[test]
fn search_text_survives_200_nested_multipart_levels() {
	let dir = tempfile::tempdir().expect("tempdir");
	let depth = 200;
	let mut message = String::from("Content-Type: multipart/mixed; boundary=b0\r\n\r\n");
	for level in 0..depth - 1 {
		message.push_str(&format!(
			"--b{level}\r\nContent-Type: multipart/mixed; boundary=b{}\r\n\r\n",
			level + 1
		));
	}
	message.push_str(&format!(
		"--b{}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\nbmVlZGxl\r\n",
		depth - 1
	));
	for level in (0..depth).rev() {
		message.push_str(&format!("--b{level}--\r\n"));
	}
	deliver(dir.path(), message.as_bytes());
	let mut session = logged_in(dir.path());
	session.command_line("a2 SELECT INBOX");

	let response = text(&session.command_line("a3 SEARCH TEXT \"bmVlZGxl\""));
	assert!(
		response.contains("a3 OK"),
		"search must complete: {response}"
	);
	assert!(
		response.contains("* SEARCH 1\r\n"),
		"TEXT must match the base64 part: {response}"
	);
}
