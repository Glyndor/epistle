use super::*;

#[test]
fn searchres_reset_on_select() {
	// RFC 5182 §2.1: a successful SELECT / EXAMINE resets the current
	// search result variable to the empty sequence. A later use of `$`
	// must therefore refuse with NO [SEARCHRES].
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), b"Subject: keeps\r\n\r\none\r\n");
	deliver(dir.path(), b"Subject: keeps\r\n\r\ntwo\r\n");
	let mut session = logged_in(dir.path());
	session.command_line("a1 SELECT INBOX");
	assert!(text(&session.command_line("a2 SEARCH ALL RETURN (SAVE)")).contains("a2 OK"));

	// Re-select the same mailbox; the saved set is gone.
	assert!(text(&session.command_line("a3 SELECT INBOX")).contains("a3 OK"));
	let response = text(&session.command_line("a4 FETCH $ FLAGS"));
	assert!(
		response.contains("[SEARCHRES]"),
		"$ after SELECT must be rejected with NO [SEARCHRES]: {response}"
	);
}

#[test]
fn searchres_reset_on_close_and_unselect() {
	// Per #976: reset also on CLOSE and UNSELECT, both of which leave the
	// selected mailbox without opening another.
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), b"Subject: x\r\n\r\nbody\r\n");
	let mut session = logged_in(dir.path());
	session.command_line("a1 SELECT INBOX");
	session.command_line("a2 SEARCH ALL RETURN (SAVE)");

	session.command_line("a3 CLOSE");
	let response = text(&session.command_line("a4 FETCH $ FLAGS"));
	assert!(
		response.contains("[SEARCHRES]"),
		"$ after CLOSE must be rejected: {response}"
	);

	// Open the mailbox again, save a set, then UNSELECT.
	session.command_line("a5 SELECT INBOX");
	session.command_line("a6 SEARCH ALL RETURN (SAVE)");
	session.command_line("a7 UNSELECT");
	let response = text(&session.command_line("a8 FETCH $ FLAGS"));
	assert!(
		response.contains("[SEARCHRES]"),
		"$ after UNSELECT must be rejected: {response}"
	);
}

#[test]
fn searchres_saved_set_tracks_messages_across_expunges() {
	// RFC 5182 §2.1: when a message in the saved set is EXPUNGEd, it is
	// automatically removed from the list. The remaining saved entries
	// reference the same messages, not the original sequence numbers.
	// The test saves only the middle message by plain SEARCH, then
	// expunges the first message so the saved value (originally seqno 2)
	// would under the seqno-based bug refer to a different message.
	// After the fix the saved set is keyed by UID; non-UID FETCH $ still
	// resolves to the middle message, not to whatever ends up at the
	// saved seqno position now.
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), b"Subject: aaa\r\n\r\none\r\n");
	deliver(dir.path(), b"Subject: middle\r\n\r\ntwo\r\n");
	deliver(dir.path(), b"Subject: ccc\r\n\r\nthree\r\n");
	let mut session = logged_in(dir.path());
	session.command_line("a1 SELECT INBOX");

	// Save only the middle message by plain SEARCH. The original
	// response line is "* SEARCH 2".
	let response = text(&session.command_line("a2 SEARCH SUBJECT middle RETURN (SAVE)"));
	assert!(response.contains("a2 OK"), "{response}");

	// Expunge the first message: the mailbox now has two messages at
	// seqnos 1 and 2 with UIDs 2 and 3.
	session.command_line(r"a3 STORE 1 +FLAGS (\Deleted)");
	session.command_line("a4 EXPUNGE");
	let response = text(&session.command_line("a5 STATUS INBOX (MESSAGES)"));
	assert!(response.contains("MESSAGES 2"), "{response}");

	// Non-UID FETCH $ must still resolve to the middle message. Under
	// the seqno-based bug the saved value 2 now points at the third
	// message (UID 3). After the fix the saved set is keyed by UID and
	// $ resolves to the live middle message (UID 2) at seqno 1.
	let response = text(&session.command_line("a6 FETCH $ (UID)"));
	assert!(response.contains("* 1 FETCH"), "{response}");
	assert!(response.contains("UID 2"), "{response}");
	assert!(
		!response.contains("UID 3"),
		"$ must remain anchored to the middle message: {response}"
	);

	// STORE $ +FLAGS (\\Flagged) marks the right message. After the fix
	// the third message is unchanged.
	session.command_line(r"a7 STORE $ +FLAGS (\Flagged)");
	let response = text(&session.command_line("a8 FETCH 2 (UID FLAGS)"));
	assert!(response.contains("UID 3"), "{response}");
	assert!(
		!response.contains("\\Flagged"),
		"\\Flagged must not leak to UID 3: {response}"
	);
	let response = text(&session.command_line("a9 FETCH 1 (FLAGS)"));
	assert!(response.contains("\\Flagged"), "{response}");
}

/// A mailbox holding `m1` to `m5` (UIDs 1 to 5) where `$` was saved by
/// `search` over m2, m4 and m5, and m4 was then expunged: UIDs 2 and 5 are
/// left, at sequence numbers 2 and 4.
fn saved_with_an_expunged_message(dir: &std::path::Path, search: &str) -> Session {
	for n in 1..=5 {
		deliver(dir, format!("Subject: m{n}\r\n\r\nbody\r\n").as_bytes());
	}
	let mut session = logged_in(dir);
	session.command_line("s1 SELECT INBOX");
	let saved = text(&session.command_line(&format!(
		"s2 {search} OR SUBJECT m2 OR SUBJECT m4 SUBJECT m5 RETURN (SAVE)"
	)));
	assert!(saved.contains("s2 OK"), "{saved}");
	session.command_line(r"s3 STORE 4 +FLAGS (\Deleted)");
	assert!(text(&session.command_line("s4 EXPUNGE")).contains("s4 OK"));
	session
}

fn fetched(response: &str) -> Vec<&str> {
	response
		.lines()
		.filter(|line| line.starts_with("* ") && line.contains(" FETCH "))
		.collect()
}

#[test]
fn searchres_fetch_and_store_use_every_remaining_saved_message() {
	for (search, prefix) in [("SEARCH", ""), ("UID SEARCH", "UID ")] {
		let dir = tempfile::tempdir().expect("tempdir");
		let mut session = saved_with_an_expunged_message(dir.path(), search);

		let response = text(&session.command_line(&format!("a1 {prefix}FETCH $ (UID)")));
		let lines = fetched(&response);
		assert_eq!(lines.len(), 2, "{search}: {response}");
		assert!(lines[0].starts_with("* 2 FETCH") && lines[0].contains("UID 2"));
		assert!(lines[1].starts_with("* 4 FETCH") && lines[1].contains("UID 5"));

		session.command_line(&format!(r"a2 {prefix}STORE $ +FLAGS (\Flagged)"));
		let response = text(&session.command_line("a3 FETCH 1:* (FLAGS)"));
		let flagged: Vec<bool> = fetched(&response)
			.iter()
			.map(|line| line.contains("\\Flagged"))
			.collect();
		assert_eq!(flagged, [false, true, false, true], "{search}: {response}");
	}
}

#[test]
fn searchres_copy_takes_every_remaining_saved_message() {
	for (search, prefix) in [("SEARCH", ""), ("UID SEARCH", "UID ")] {
		let dir = tempfile::tempdir().expect("tempdir");
		let mut session = saved_with_an_expunged_message(dir.path(), search);
		session.command_line("a1 CREATE Kept");

		let response = text(&session.command_line(&format!("a2 {prefix}COPY $ Kept")));
		assert!(response.contains("a2 OK"), "{search}: {response}");
		session.command_line("a3 SELECT Kept");
		let response = text(&session.command_line("a4 FETCH 1:* (BODY.PEEK[HEADER])"));
		assert!(response.contains("Subject: m2"), "{search}: {response}");
		assert!(response.contains("Subject: m5"), "{search}: {response}");
		assert!(response.contains("* 2 FETCH"), "{search}: {response}");
		assert!(!response.contains("* 3 FETCH"), "{search}: {response}");
	}
}

#[test]
fn searchres_uid_expunge_removes_only_saved_messages() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut session = saved_with_an_expunged_message(dir.path(), "UID SEARCH");
	session.command_line(r"a1 STORE 1:* +FLAGS (\Deleted)");

	let response = text(&session.command_line("a2 UID EXPUNGE $"));
	assert!(response.contains("a2 OK"), "{response}");
	let response = text(&session.command_line("a3 FETCH 1:* (UID)"));
	let lines = fetched(&response);
	assert_eq!(lines.len(), 2, "{response}");
	assert!(
		lines[0].contains("UID 1") && lines[1].contains("UID 3"),
		"{response}"
	);
}

#[test]
fn searchres_dollar_as_a_search_criterion_matches_the_saved_messages() {
	// RFC 5182 §2.1: `$` also names the saved set inside a SEARCH criterion,
	// plain or with UID. The saved message is the middle one, at sequence
	// number 2 and UID 2. The control at the end: a set dropped by SELECT
	// matches nothing.
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), b"Subject: aaa\r\n\r\none\r\n");
	deliver(dir.path(), b"Subject: middle\r\n\r\ntwo\r\n");
	deliver(dir.path(), b"Subject: ccc\r\n\r\nthree\r\n");
	let mut session = logged_in(dir.path());
	session.command_line("a1 SELECT INBOX");
	let saved = text(&session.command_line("a2 SEARCH SUBJECT middle RETURN (SAVE)"));
	assert!(saved.contains("a2 OK"), "{saved}");

	let response = text(&session.command_line("a3 SEARCH $"));
	assert!(response.contains("* SEARCH 2\r\n"), "{response}");
	let response = text(&session.command_line("a4 SEARCH NOT $"));
	assert!(response.contains("* SEARCH 1 3\r\n"), "{response}");
	let response = text(&session.command_line("a5 UID SEARCH UID $"));
	assert!(response.contains("* SEARCH 2\r\n"), "{response}");
	let response = text(&session.command_line("a6 UID SEARCH NOT UID $"));
	assert!(response.contains("* SEARCH 1 3\r\n"), "{response}");

	// A new SELECT drops the saved set, so the criterion matches nothing.
	session.command_line("a7 SELECT INBOX");
	let response = text(&session.command_line("a8 SEARCH $"));
	assert!(response.contains("a8 NO [SEARCHRES]"), "{response}");
}

#[test]
fn searchres_dollar_in_sort_and_thread_without_a_save_is_refused() {
	// The criteria of SORT and THREAD take `$` as SEARCH does: with no saved
	// set it is refused with NO [SEARCHRES], not answered as no hits.
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), b"Subject: one\r\n\r\none\r\n");
	let mut session = logged_in(dir.path());
	session.command_line("a1 SELECT INBOX");
	for line in [
		"a2 SORT (ARRIVAL) UTF-8 $",
		"a3 THREAD ORDEREDSUBJECT UTF-8 $",
		"a4 UID SEARCH UID $",
	] {
		let response = text(&session.command_line(line));
		let tag = &line[..2];
		assert!(
			response.contains(&format!("{tag} NO [SEARCHRES]")),
			"{line}: {response}"
		);
	}
}
