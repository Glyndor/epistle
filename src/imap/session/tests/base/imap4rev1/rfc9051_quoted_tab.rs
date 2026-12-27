use super::*;

#[test]
fn a_literal_holding_a_tab_is_a_quoted_string_that_keeps_the_tab() {
	// RFC 9051 QUOTED-CHAR allows a TAB inside a quoted string, and a literal
	// is written into the command as one. The subject is "hello", which only
	// matches "hel<TAB>lo" if the TAB is dropped, so no match shows it was kept.
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), b"Subject: hello\r\n\r\none\r\n");
	let mut session = logged_in(dir.path());
	session.command_line("a1 SELECT INBOX");

	let announced = session.command_line("a2 SEARCH SUBJECT {6}");
	assert_eq!(announced.collect_literal, Some(6));
	session.literal_done(b"hel\tlo");
	let response = text(&session.command_line(""));
	assert!(response.contains("a2 OK"), "{response}");
	assert!(!response.contains("* SEARCH 1"), "{response}");
}

#[test]
fn a_mailbox_name_holding_a_tab_is_read_and_create_refuses_it() {
	// The parser keeps the TAB in a quoted mailbox name, and the mailbox rule
	// refuses it, as docs/validation.md says: CREATE answers NO and makes no
	// mailbox.
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), b"Subject: hello\r\n\r\none\r\n");
	let mut session = logged_in(dir.path());
	let response = text(&session.command_line("a1 CREATE \"a\tb\""));
	assert!(response.starts_with("a1 NO"), "{response}");
	assert!(
		!crate::imap::mailbox::exists(dir.path(), "alice", "a\tb"),
		"no mailbox is made for a name with a TAB"
	);
}

#[test]
fn a_literal_holding_a_carriage_return_is_still_refused() {
	// Only a TAB is let through: a CR in a literal fails the command, as before.
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), b"Subject: hello\r\n\r\none\r\n");
	let mut session = logged_in(dir.path());
	session.command_line("a1 SELECT INBOX");

	let announced = session.command_line("a2 SEARCH SUBJECT {7}");
	assert_eq!(announced.collect_literal, Some(7));
	session.literal_done(b"hel\rlo?");
	let response = text(&session.command_line(""));
	assert!(response.starts_with("a2 BAD"), "{response}");
}
