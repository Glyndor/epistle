//! A MOVE whose sources cannot be removed answers NO, and takes back the
//! copies it made of them, so a retry copies each message once.

use super::*;

#[cfg(unix)]
#[test]
fn a_move_whose_sources_cannot_be_removed_answers_no_and_leaves_no_copy() {
	use std::os::unix::fs::PermissionsExt;
	let dir = tempfile::tempdir().expect("tempdir");
	for n in 0..3 {
		deliver(
			dir.path(),
			format!("Subject: m{n}\r\n\r\nbody\r\n").as_bytes(),
		);
	}
	let mut session = logged_in(dir.path());
	session.command_line("a2 CREATE Archive");
	session.command_line("a3 SELECT INBOX");
	let new_dir = dir.path().join("accounts").join("alice").join("new");
	std::fs::set_permissions(&new_dir, std::fs::Permissions::from_mode(0o555)).expect("chmod");
	let probe = new_dir.join(".probe");
	if std::fs::File::create(&probe).is_ok() {
		// Running as root: the mode does not stop the removals.
		let _ = std::fs::remove_file(&probe);
		std::fs::set_permissions(&new_dir, std::fs::Permissions::from_mode(0o755))
			.expect("restore");
		return;
	}
	let moved = text(&session.command_line("b1 MOVE 1:3 Archive"));
	std::fs::set_permissions(&new_dir, std::fs::Permissions::from_mode(0o755)).expect("restore");
	assert!(moved.contains("b1 NO [SERVERBUG] move failed"), "{moved}");
	assert!(!moved.contains("COPYUID"), "{moved}");
	let archived = crate::imap::mailbox::Snapshot::open(
		dir.path(),
		"alice",
		"Archive",
		&crate::storage::MessageCrypto::disabled(),
	)
	.map_or(0, |snapshot| snapshot.len());
	assert_eq!(
		archived, 0,
		"the copies of sources that stayed are taken back"
	);
}
