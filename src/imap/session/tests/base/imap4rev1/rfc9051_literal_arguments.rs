use super::*;

#[test]
fn search_reads_a_literal_argument_as_one_string() {
	// RFC 9051 §4.3: a literal may stand for any string argument, and the
	// command goes on after it. The literal is the value `other`, and the
	// line that follows it adds `ALL` to the same SEARCH.
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), b"Subject: hello\r\n\r\none\r\n");
	deliver(dir.path(), b"Subject: other\r\n\r\ntwo\r\n");
	let mut session = logged_in(dir.path());
	session.command_line("a1 SELECT INBOX");

	let announced = session.command_line("a2 SEARCH SUBJECT {5}");
	assert_eq!(text(&announced), "+ ready for literal data\r\n");
	assert_eq!(announced.collect_literal, Some(5));
	assert!(text(&session.literal_done(b"hello")).is_empty());
	let response = text(&session.command_line(""));
	assert!(response.contains("* SEARCH 1\r\n"), "{response}");
	assert!(response.contains("a2 OK"), "{response}");

	let announced = session.command_line("a3 SEARCH SUBJECT {5}");
	assert_eq!(announced.collect_literal, Some(5));
	session.literal_done(b"other");
	let response = text(&session.command_line(" ALL"));
	assert!(response.contains("* SEARCH 2\r\n"), "{response}");
	assert!(response.contains("a3 OK"), "{response}");
}

#[test]
fn a_literal_holding_a_command_is_refused_and_not_run() {
	// The bytes of a literal are data: a line break inside one never ends
	// the command, so the CREATE it spells is not run.
	let dir = tempfile::tempdir().expect("tempdir");
	let mut session = logged_in(dir.path());
	let payload = b"z CREATE Injected\r\n";
	let announced = session.command_line(&format!("a1 SEARCH SUBJECT {{{}+}}", payload.len()));
	assert_eq!(announced.collect_literal, Some(payload.len()));
	assert!(text(&announced).is_empty(), "{}", text(&announced));
	session.literal_done(payload);
	let response = text(&session.command_line(""));
	assert!(response.starts_with("a1 BAD"), "{response}");
	assert!(
		!response.contains("z OK") && !response.contains("z NO"),
		"{response}"
	);
	let list = text(&session.command_line("a2 LIST \"\" *"));
	assert!(!list.contains("Injected"), "{list}");
}

#[test]
fn a_literal_above_the_command_limit_is_refused_before_it_is_sent() {
	// 8 KiB is the largest literal a command other than APPEND may carry.
	// One octet more is refused with BAD, before the client sends it.
	let dir = tempfile::tempdir().expect("tempdir");
	let mut session = logged_in(dir.path());
	let refused = session.command_line("a1 SEARCH SUBJECT {8193}");
	assert!(
		text(&refused).starts_with("a1 BAD [TOOBIG]"),
		"{}",
		text(&refused)
	);
	assert_eq!(refused.collect_literal, None);
	let accepted = session.command_line("a2 SEARCH SUBJECT {8192}");
	assert_eq!(accepted.collect_literal, Some(8192));
}

#[test]
fn a_literal_before_sign_in_is_limited_to_four_kibibytes() {
	// Before sign-in a connection may send 4 KiB of literals in all.
	let dir = tempfile::tempdir().expect("tempdir");
	let mut session = Session::new("mail.example.org", dir.path().to_path_buf(), directory());
	let refused = session.command_line("a1 CREATE {4097}");
	assert!(
		text(&refused).starts_with("a1 BAD [TOOBIG]"),
		"{}",
		text(&refused)
	);
	let accepted = session.command_line("a2 CREATE {4096}");
	assert_eq!(accepted.collect_literal, Some(4096));
	session.literal_done(&[b'x'; 4096]);
	session.command_line("");

	let refused = session.command_line("a3 CREATE {1}");
	assert!(
		text(&refused).starts_with("a3 BAD [TOOBIG]"),
		"{}",
		text(&refused)
	);
}

#[test]
fn a_command_takes_at_most_sixty_four_literals() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut session = logged_in(dir.path());
	let mut output = session.command_line("a1 SEARCH {1}");
	for _ in 1..64 {
		assert_eq!(output.collect_literal, Some(1));
		session.literal_done(b"x");
		output = session.command_line(" {1}");
	}
	assert_eq!(
		output.collect_literal,
		Some(1),
		"the 64th literal is accepted"
	);
	session.literal_done(b"x");
	let refused = session.command_line(" {1}");
	assert!(
		text(&refused).starts_with("a1 BAD [TOOBIG]"),
		"{}",
		text(&refused)
	);
}

#[test]
fn a_tagless_line_that_announces_a_literal_discards_it() {
	// `x{19+}` has no tag, so it is refused without one. Its payload is
	// already on the wire, so it is drained rather than run as a command.
	let dir = tempfile::tempdir().expect("tempdir");
	let mut session = logged_in(dir.path());
	let refused = session.command_line("x{19+}");
	assert!(text(&refused).starts_with("* BAD"), "{}", text(&refused));
	assert_eq!(refused.discard_literal, Some(19));
	assert_eq!(refused.collect_literal, None);
}

#[test]
fn a_literal_command_whose_tag_is_not_an_atom_is_answered_without_it() {
	// `A/B` is not a tag the parser accepts, so the line is refused without
	// one: no answer carries the invalid tag, and the announced literal is
	// not asked for.
	let dir = tempfile::tempdir().expect("tempdir");
	let mut session = logged_in(dir.path());
	let refused = session.command_line("A/B SEARCH SUBJECT {9999}");
	let response = text(&refused);
	assert!(response.contains("BAD"), "{response}");
	assert!(!response.contains("A/B"), "{response}");
	assert_eq!(refused.collect_literal, None);

	// A tag with a carriage return is refused the same way, and its
	// non-synchronizing literal is drained rather than run.
	let refused = session.command_line("A\rB SEARCH SUBJECT {5+}");
	let response = text(&refused);
	assert!(response.contains("BAD"), "{response}");
	assert!(!response.contains("A\rB"), "{response:?}");
	assert_eq!(refused.discard_literal, Some(5));
}

#[test]
fn a_literal_command_with_a_valid_tag_still_collects_its_literal() {
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), b"Subject: hello\r\n\r\none\r\n");
	let mut session = logged_in(dir.path());
	session.command_line("A0001 SELECT INBOX");
	let announced = session.command_line("A0001 SEARCH SUBJECT {5}");
	assert_eq!(announced.collect_literal, Some(5));
	session.literal_done(b"hello");
	let response = text(&session.command_line(""));
	assert!(response.contains("* SEARCH 1\r\n"), "{response}");
	assert!(response.contains("A0001 OK"), "{response}");
}

#[test]
fn a_quoted_special_inside_a_literal_is_matched_as_data() {
	// The literal holds `"` and `\`; they are escaped when the literal is
	// written into the command, so the SEARCH matches the subject as it is.
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), b"Subject: a\"b\\c\r\n\r\nbody\r\n");
	let mut session = logged_in(dir.path());
	session.command_line("a1 SELECT INBOX");
	let announced = session.command_line("a2 SEARCH SUBJECT {5}");
	assert_eq!(announced.collect_literal, Some(5));
	session.literal_done(b"a\"b\\c");
	let response = text(&session.command_line(""));
	assert!(response.contains("* SEARCH 1\r\n"), "{response}");
	assert!(response.contains("a2 OK"), "{response}");
}

#[test]
fn a_literal_holding_a_control_character_is_refused_but_a_tab_is_kept() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut session = logged_in(dir.path());
	session.command_line("a0 SELECT INBOX");
	session.command_line("a1 SEARCH SUBJECT {3}");
	session.literal_done(b"a\x01b");
	let response = text(&session.command_line(""));
	assert!(
		response.contains("a1 BAD [CLIENTBUG] literal holds a control character"),
		"{response}"
	);
	let announced = session.command_line("a2 SEARCH SUBJECT {3}");
	assert_eq!(announced.collect_literal, Some(3));
	session.literal_done(b"a\tb");
	let response = text(&session.command_line(""));
	assert!(response.contains("a2 OK"), "{response}");
}

#[test]
fn a_literal_that_is_not_utf8_fails_the_command_and_the_rest_of_its_line_is_not_run_as_new() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut session = logged_in(dir.path());
	session.command_line("a1 SEARCH SUBJECT {2}");
	session.literal_done(&[0xff, 0xfe]);
	let response = text(&session.command_line(" ALL"));
	assert!(
		response.contains("a1 BAD [CLIENTBUG] literal is not UTF-8"),
		"{response}"
	);
	assert!(!response.contains("a1 OK"), "{response}");
	assert!(!response.contains("* SEARCH"), "{response}");
}

#[test]
fn a_non_synchronizing_literal_over_the_limit_is_drained_and_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut session = logged_in(dir.path());
	let refused = session.command_line("a1 SEARCH SUBJECT {8193+}");
	assert!(
		text(&refused).starts_with("a1 BAD [TOOBIG]"),
		"{}",
		text(&refused)
	);
	assert_eq!(refused.discard_literal, Some(8193));
	assert_eq!(refused.collect_literal, None);
}

#[test]
fn pre_sign_in_literals_add_up_across_commands() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut session = Session::new("mail.example.org", dir.path().to_path_buf(), directory());
	let accepted = session.command_line("a1 CREATE {3000+}");
	assert_eq!(accepted.collect_literal, Some(3000));
	session.literal_done(&[b'x'; 3000]);
	// The rest of the first command completes it, before the next one starts.
	session.command_line("");
	let refused = session.command_line("a2 CREATE {2000+}");
	assert!(
		text(&refused).starts_with("a2 BAD [TOOBIG]"),
		"{}",
		text(&refused)
	);
	assert_eq!(refused.discard_literal, Some(2000));
}

#[test]
fn a_line_over_the_command_line_cap_discards_the_literal_it_announces() {
	// The network layer never hands such a line over, but a caller that does
	// must not leave the announced payload in the stream as the next command.
	let dir = tempfile::tempdir().expect("tempdir");
	let mut session = logged_in(dir.path());
	let line = format!(
		"a1 CREATE \"{}\" {{5+}}",
		"x".repeat(crate::imap::command::MAX_COMMAND_LINE)
	);
	let refused = session.command_line(&line);
	assert!(
		text(&refused).contains("BAD [CLIENTBUG] malformed command"),
		"{}",
		text(&refused)
	);
	assert_eq!(refused.discard_literal, Some(5));
}
