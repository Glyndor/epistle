use super::*;

#[test]
fn setmetadata_then_getmetadata_roundtrip() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut session = logged_in(dir.path());

	let response = text(&session.command_line("a2 SETMETADATA INBOX (/private/comment \"hello\")"));
	assert!(
		response.contains("a2 OK SETMETADATA completed"),
		"{response}"
	);

	let response = text(&session.command_line("a3 GETMETADATA INBOX /private/comment"));
	assert!(response.contains("* METADATA \"INBOX\""), "{response}");
	assert!(response.contains("/private/comment"), "{response}");
	assert!(response.contains("hello"), "{response}");
	assert!(
		response.contains("a3 OK GETMETADATA completed"),
		"{response}"
	);
}

#[test]
fn setmetadata_nil_deletes_entry() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut session = logged_in(dir.path());
	session.command_line("a2 SETMETADATA INBOX (/private/x \"v\")");
	session.command_line("a3 SETMETADATA INBOX (/private/x NIL)");
	// Deleted entry yields no untagged METADATA line.
	let response = text(&session.command_line("a4 GETMETADATA INBOX /private/x"));
	assert!(!response.contains("* METADATA"), "{response}");
	assert!(
		response.contains("a4 OK GETMETADATA completed"),
		"{response}"
	);
}

#[test]
fn server_level_metadata_uses_empty_mailbox() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut session = logged_in(dir.path());
	session.command_line("a2 SETMETADATA \"\" (/shared/vendor/x \"y\")");
	let response = text(&session.command_line("a3 GETMETADATA \"\" /shared/vendor/x"));
	assert!(response.contains("/shared/vendor/x"), "{response}");
	assert!(response.contains("y"), "{response}");
}

#[test]
fn setmetadata_rejects_bad_entry_and_missing_mailbox() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut session = logged_in(dir.path());
	let response = text(&session.command_line("a2 SETMETADATA INBOX (badentry \"v\")"));
	assert!(response.contains("a2 BAD"), "{response}");
	let response = text(&session.command_line("a3 GETMETADATA Nope /private/x"));
	assert!(
		response.contains("a3 NO [NONEXISTENT] no such mailbox"),
		"{response}"
	);
}

#[test]
fn uidonly_rejects_sequence_commands() {
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), b"Subject: a\r\n\r\none\r\n");
	let mut session = logged_in(dir.path());
	session.command_line("a2 ENABLE UIDONLY");
	session.command_line("a3 SELECT INBOX");

	// A sequence-number FETCH is refused; UID FETCH works.
	let response = text(&session.command_line("a4 FETCH 1 (FLAGS)"));
	assert!(response.contains("a4 BAD [UIDREQUIRED]"), "{response}");

	let response = text(&session.command_line("a5 UID FETCH 1 (FLAGS)"));
	assert!(response.contains("* UIDFETCH 1 ("), "{response}");
	assert!(!response.contains("FETCH (UID"), "no seq FETCH: {response}");
}

#[test]
fn uidonly_enable_refused_when_selected() {
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), b"Subject: a\r\n\r\none\r\n");
	let mut session = logged_in(dir.path());
	session.command_line("a2 SELECT INBOX");
	let response = text(&session.command_line("a3 ENABLE UIDONLY"));
	assert!(response.contains("a3 BAD"), "{response}");
}

#[test]
fn uidonly_expunge_reports_vanished() {
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), b"Subject: a\r\n\r\none\r\n");
	deliver(dir.path(), b"Subject: b\r\n\r\ntwo\r\n");
	let mut session = logged_in(dir.path());
	session.command_line("a2 ENABLE UIDONLY");
	session.command_line("a3 SELECT INBOX");
	session.command_line("a4 UID STORE 1 +FLAGS (\\Deleted)");
	let response = text(&session.command_line("a5 EXPUNGE"));
	assert!(response.contains("* VANISHED 1"), "{response}");
	assert!(
		!response.contains("EXPUNGE\r\n* "),
		"no seq EXPUNGE: {response}"
	);
}

#[test]
fn setmetadata_over_a_bound_says_which_one() {
	use crate::imap::metadata::{MAX_ENTRIES_PER_STORE, MAX_VALUE_OCTETS};
	let dir = tempfile::tempdir().expect("tempdir");
	let mut session = logged_in(dir.path());

	let value = "x".repeat(MAX_VALUE_OCTETS + 1);
	let response =
		text(&session.command_line(&format!("a2 SETMETADATA INBOX (/private/a \"{value}\")")));
	assert!(
		response.starts_with("a2 NO [METADATA MAXSIZE 16384]"),
		"{response}"
	);

	for i in 0..MAX_ENTRIES_PER_STORE {
		session.command_line(&format!("b SETMETADATA INBOX (/private/e{i} \"v\")"));
	}
	let response = text(&session.command_line("c SETMETADATA INBOX (/private/more \"v\")"));
	assert!(
		response.starts_with("c NO [METADATA TOOMANY]"),
		"{response}"
	);
}

#[test]
fn setmetadata_rejects_store_octet_overflow_without_partial_write() {
	use crate::imap::metadata::{MAX_STORE_OCTETS, MAX_VALUE_OCTETS};
	const { assert!(MAX_STORE_OCTETS == 65_536) };
	let dir = tempfile::tempdir().expect("tempdir");
	let mut session = logged_in(dir.path());
	let value = "x".repeat(16_384);
	for (tag, entry) in [("a2", "a"), ("a3", "b")] {
		let command = format!("{tag} SETMETADATA INBOX (/private/{entry} \"{value}\")");
		let response = text(&session.command_line(&command));
		assert!(
			response.starts_with(&format!("{tag} OK SETMETADATA completed")),
			"{response}"
		);
	}
	let large = "x".repeat(MAX_VALUE_OCTETS);
	let command = format!("a4 SETMETADATA INBOX (/private/small \"v\" /private/large \"{large}\")");
	let response = text(&session.command_line(&command));
	assert_eq!(
		response,
		"a4 NO [METADATA TOOMANY] too many annotations\r\n"
	);
	let entries = crate::imap::metadata::get_all(dir.path(), "alice", "INBOX");
	assert_eq!(entries.len(), 2);
	assert!(entries.iter().all(|(entry, _)| entry != "/private/small"));
	assert!(entries.iter().all(|(entry, _)| entry != "/private/large"));
	assert!(
		entries
			.iter()
			.all(|(entry, _)| entry == "/private/a" || entry == "/private/b")
	);
}

#[test]
fn setmetadata_write_failure_returns_serverbug() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut session = logged_in(dir.path());
	let new_dir =
		crate::imap::mailbox::mailbox_dir(dir.path(), "alice", "INBOX").expect("INBOX path");
	let store_path = new_dir.parent().expect("store parent").join(".metadata");
	std::fs::create_dir(&store_path).expect("block store path");
	let response = text(&session.command_line("a2 SETMETADATA INBOX (/private/a \"v\")"));
	assert_eq!(response, "a2 NO [SERVERBUG] SETMETADATA failed\r\n");
}

#[test]
fn setmetadata_missing_mailbox_returns_nonexistent_without_writing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut session = logged_in(dir.path());
	let response = text(&session.command_line("a2 SETMETADATA Nope (/private/a \"v\")"));
	assert_eq!(response, "a2 NO [NONEXISTENT] no such mailbox\r\n");
	assert!(crate::imap::metadata::get_all(dir.path(), "alice", "Nope").is_empty());
}
