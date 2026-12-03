//! A mailbox deleted and created again gets a new UIDVALIDITY (RFC 9051
//! §2.3.1.1), even within the same second. Its `MAILBOXID` (RFC 8474) is a
//! UUID that stays through a rename and a restart and changes when the
//! mailbox is deleted and created again.

use super::*;

fn status(session: &mut Session, tag: &str) -> String {
	text(&session.command_line(&format!("{tag} STATUS box (UIDVALIDITY UIDNEXT)")))
}

#[test]
fn recreated_mailbox_has_a_new_uidvalidity() {
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), b"Subject: inbox\r\n\r\nbody\r\n");
	let crypto = crate::storage::MessageCrypto::disabled();
	let mut session = logged_in(dir.path());
	assert!(text(&session.command_line("c1 CREATE box")).contains("c1 OK"));
	mailbox::append(
		dir.path(),
		"alice",
		"box",
		&[],
		b"Subject: 1\r\n\r\nx\r\n",
		&crypto,
	)
	.expect("append");
	let before = status(&mut session, "s1");
	assert!(text(&session.command_line("d1 DELETE box")).contains("d1 OK"));
	assert!(text(&session.command_line("c2 CREATE box")).contains("c2 OK"));
	mailbox::append(
		dir.path(),
		"alice",
		"box",
		&[],
		b"Subject: 2\r\n\r\nx\r\n",
		&crypto,
	)
	.expect("append");
	let after = status(&mut session, "s2");
	assert!(after.contains("UIDNEXT 2"), "{after}");
	assert_ne!(before.replace("s1 ", ""), after.replace("s2 ", ""));
}

/// The id inside `MAILBOXID (...)` in `response`.
fn mailbox_id(response: &str) -> String {
	let (_, rest) = response.split_once("MAILBOXID (").expect("MAILBOXID");
	rest.split_once(')')
		.expect("closing parenthesis")
		.0
		.to_string()
}

fn status_id(session: &mut Session, tag: &str, name: &str) -> String {
	mailbox_id(&text(
		&session.command_line(&format!("{tag} STATUS {name} (MAILBOXID)")),
	))
}

#[test]
fn mailboxid_is_a_uuid_without_hyphens_and_select_and_status_agree() {
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), b"Subject: inbox\r\n\r\nbody\r\n");
	let mut session = logged_in(dir.path());
	assert!(text(&session.command_line("c1 CREATE box")).contains("c1 OK"));
	let selected = mailbox_id(&text(&session.command_line("s1 SELECT box")));
	assert_eq!(selected.len(), 32, "{selected}");
	assert!(
		selected
			.bytes()
			.all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
		"{selected}"
	);
	let parsed = uuid::Uuid::parse_str(&selected).expect("a UUID");
	assert_eq!(parsed.get_version_num(), 4);
	assert_eq!(status_id(&mut session, "s2", "box"), selected);
	let examined = mailbox_id(&text(&session.command_line("s3 EXAMINE box")));
	assert_eq!(examined, selected);
}

#[test]
fn mailboxid_is_recorded_owner_only_and_survives_a_new_session() {
	use std::os::unix::fs::PermissionsExt;
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), b"Subject: inbox\r\n\r\nbody\r\n");
	let mut first = logged_in(dir.path());
	assert!(text(&first.command_line("c1 CREATE box")).contains("c1 OK"));
	let before = status_id(&mut first, "s1", "box");
	let file = mailbox::mailbox_dir(dir.path(), "alice", "box")
		.expect("mailbox directory")
		.join(".mailbox-id");
	let recorded = std::fs::read_to_string(&file).expect("recorded id");
	assert_eq!(recorded.trim().replace('-', ""), before);
	let mode = std::fs::metadata(&file)
		.expect("metadata")
		.permissions()
		.mode();
	assert_eq!(mode & 0o777, 0o600);
	let mut second = logged_in(dir.path());
	assert_eq!(status_id(&mut second, "s2", "box"), before);
}

#[test]
fn mailboxid_follows_a_renamed_mailbox() {
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), b"Subject: inbox\r\n\r\nbody\r\n");
	let mut session = logged_in(dir.path());
	assert!(text(&session.command_line("c1 CREATE box")).contains("c1 OK"));
	let before = status_id(&mut session, "s1", "box");
	assert!(text(&session.command_line("r1 RENAME box moved")).contains("r1 OK"));
	assert_eq!(status_id(&mut session, "s2", "moved"), before);
}

#[test]
fn recreated_mailbox_has_a_new_mailboxid() {
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), b"Subject: inbox\r\n\r\nbody\r\n");
	let mut session = logged_in(dir.path());
	assert!(text(&session.command_line("c1 CREATE box")).contains("c1 OK"));
	let before = status_id(&mut session, "s1", "box");
	assert!(text(&session.command_line("d1 DELETE box")).contains("d1 OK"));
	assert!(text(&session.command_line("c2 CREATE box")).contains("c2 OK"));
	assert_ne!(status_id(&mut session, "s2", "box"), before);
}

#[test]
fn a_mailbox_made_before_ids_existed_gets_one_that_then_stays() {
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), b"Subject: inbox\r\n\r\nbody\r\n");
	let mut session = logged_in(dir.path());
	assert!(text(&session.command_line("c1 CREATE box")).contains("c1 OK"));
	let file = mailbox::mailbox_dir(dir.path(), "alice", "box")
		.expect("mailbox directory")
		.join(".mailbox-id");
	std::fs::remove_file(&file).expect("an old mailbox has no id file");
	let first = status_id(&mut session, "s1", "box");
	assert!(file.is_file());
	assert_eq!(status_id(&mut session, "s2", "box"), first);
}

#[test]
fn the_inbox_has_a_stable_mailboxid_too() {
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), b"Subject: inbox\r\n\r\nbody\r\n");
	let mut session = logged_in(dir.path());
	let first = status_id(&mut session, "s1", "INBOX");
	assert_eq!(status_id(&mut session, "s2", "INBOX"), first);
}

#[test]
fn a_damaged_mailbox_id_file_refuses_every_command_that_would_announce_it() {
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), b"Subject: inbox\r\n\r\nbody\r\n");
	let mut session = logged_in(dir.path());
	assert!(text(&session.command_line("c1 CREATE box")).contains("c1 OK"));
	let file = mailbox::mailbox_dir(dir.path(), "alice", "box")
		.expect("mailbox directory")
		.join(".mailbox-id");
	std::fs::write(&file, "not a uuid").expect("damage the file");

	for command in [
		"s1 STATUS box (MAILBOXID)",
		"s2 SELECT box",
		"s3 EXAMINE box",
		"s4 LIST \"\" box RETURN (STATUS (MAILBOXID))",
	] {
		let tag = command.split(' ').next().expect("tag");
		let reply = text(&session.command_line(command));
		assert!(
			reply.contains(&format!("{tag} NO [SERVERBUG] mailbox id unavailable")),
			"{command}: {reply}"
		);
		assert!(!reply.contains("MAILBOXID ("), "{command}: {reply}");
		assert!(!reply.contains(dir.path().to_str().expect("utf-8 path")));
		assert!(!reply.contains("alice"), "{command}: {reply}");
	}
	assert_eq!(
		std::fs::read_to_string(&file).expect("the file"),
		"not a uuid"
	);
}
