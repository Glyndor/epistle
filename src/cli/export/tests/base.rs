use super::*;
use crate::test_support::mailbox::stored_messages;

/// Write a raw message into an account's INBOX (`new`).
fn deliver(data_dir: &Path, account: &str, body: &[u8]) {
	let new_dir = data_dir.join("accounts").join(account).join("new");
	std::fs::create_dir_all(&new_dir).expect("dirs");
	let id = uuid::Uuid::now_v7();
	std::fs::write(new_dir.join(format!("{id}.eml")), body).expect("write");
}

#[test]
fn export_decrypts_encrypted_store_to_plaintext_mbox() {
	// With encryption on, the on-disk message is ciphertext but the exported
	// mbox stream must carry the plaintext.
	let dir = tempfile::tempdir().expect("tempdir");
	let crypto = MessageCrypto::for_test(b"0123456789abcdef0123456789abcdef");
	mailbox::append(
		dir.path(),
		"alice",
		"INBOX",
		&[],
		b"Subject: hi\r\n\r\nsecret export body\r\n",
		&crypto,
	)
	.expect("append");
	// The stored file is encrypted.
	let new_dir = dir.path().join("accounts").join("alice").join("new");
	let stored = std::fs::read(
		stored_messages(&new_dir)
			.first()
			.expect("one stored message"),
	)
	.expect("read");
	assert!(
		stored.starts_with(b"EPENC1\0"),
		"stored message is encrypted"
	);

	let mut out = Vec::new();
	assert_eq!(
		run(dir.path(), "alice", &crypto, &mut out),
		ExitCode::SUCCESS
	);
	let text = String::from_utf8(out).expect("utf8");
	assert!(text.contains("secret export body"), "{text}");
}

#[test]
fn maildir_flags_are_canonical_order() {
	let flags = [Flag::Seen, Flag::Draft, Flag::Answered];
	// Output is always D F R S T order regardless of input order.
	assert_eq!(maildir_flags(&flags), "DRS");
	assert_eq!(maildir_flags(&[]), "");
	assert_eq!(maildir_flags(&[Flag::Deleted, Flag::Flagged]), "FT");
}

#[test]
fn maildir_export_writes_messages_to_cur() {
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), "alice", b"Subject: one\r\n\r\nbody one\r\n");
	deliver(dir.path(), "alice", b"Subject: two\r\n\r\nbody two\r\n");

	let out = tempfile::tempdir().expect("out");
	assert_eq!(
		run_maildir(dir.path(), "alice", &MessageCrypto::disabled(), out.path()),
		ExitCode::SUCCESS
	);
	let cur = out.path().join("cur");
	let files: Vec<_> = std::fs::read_dir(&cur)
		.expect("cur exists")
		.flatten()
		.collect();
	assert_eq!(files.len(), 2, "two messages exported");
	// Maildir filenames carry the `:2,` info suffix.
	assert!(
		files
			.iter()
			.all(|f| f.file_name().to_string_lossy().contains(":2,")),
		"maildir info suffix present"
	);
}

#[test]
fn maildir_export_round_trips_through_import() {
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), "alice", b"Subject: hello\r\n\r\nround trip\r\n");

	let out = tempfile::tempdir().expect("out");
	assert_eq!(
		run_maildir(dir.path(), "alice", &MessageCrypto::disabled(), out.path()),
		ExitCode::SUCCESS
	);

	// Import the exported Maildir into a fresh account and confirm the
	// message survives.
	let dest = tempfile::tempdir().expect("dest");
	assert_eq!(
		crate::cli::import::run_maildir(
			dest.path(),
			"bob",
			&MessageCrypto::disabled(),
			out.path(),
			false,
			crate::smtp::session::MAX_MESSAGE_SIZE,
			&mut std::io::sink()
		),
		ExitCode::SUCCESS
	);
	let snapshot =
		Snapshot::open(dest.path(), "bob", "INBOX", &MessageCrypto::disabled()).expect("inbox");
	assert_eq!(snapshot.messages().count(), 1);
	let message = snapshot.messages().next().expect("message");
	let data = snapshot.read(message).expect("read");
	assert!(
		String::from_utf8_lossy(&data).contains("round trip"),
		"content preserved"
	);
}

/// The export holds decrypted mail: the tree and the messages are for the owner
/// alone, whatever the umask of the operator.
#[test]
fn maildir_export_is_private_to_the_owner() {
	use std::os::unix::fs::PermissionsExt;
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), "alice", b"Subject: one\r\n\r\nbody one\r\n");
	let out = tempfile::tempdir().expect("out");
	let target = out.path().join("export");
	assert_eq!(
		run_maildir(dir.path(), "alice", &MessageCrypto::disabled(), &target),
		ExitCode::SUCCESS
	);
	let mode = |path: &Path| {
		std::fs::metadata(path)
			.expect("metadata")
			.permissions()
			.mode()
			& 0o777
	};
	assert_eq!(mode(&target.join("cur")), 0o700);
	let file = std::fs::read_dir(target.join("cur"))
		.expect("cur")
		.flatten()
		.next()
		.expect("one message");
	assert_eq!(mode(&file.path()), 0o600);
}

/// A second export into the same place must not leave the first one's looser
/// modes in force: `mkdir`/`open` apply a mode only to what they create.
#[test]
fn a_repeated_export_tightens_what_was_already_there() {
	use std::os::unix::fs::PermissionsExt;
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), "alice", b"Subject: one\r\n\r\nbody one\r\n");
	let out = tempfile::tempdir().expect("out");
	let target = out.path().join("export");
	assert_eq!(
		run_maildir(dir.path(), "alice", &MessageCrypto::disabled(), &target),
		ExitCode::SUCCESS
	);
	let loosen = |path: &Path, mode: u32| {
		std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
	};
	let file = std::fs::read_dir(target.join("cur"))
		.expect("cur")
		.flatten()
		.next()
		.expect("one message")
		.path();
	loosen(&target.join("cur"), 0o755);
	loosen(&file, 0o644);
	assert_eq!(
		run_maildir(dir.path(), "alice", &MessageCrypto::disabled(), &target),
		ExitCode::SUCCESS
	);
	let mode = |path: &Path| {
		std::fs::metadata(path)
			.expect("metadata")
			.permissions()
			.mode()
			& 0o777
	};
	assert_eq!(mode(&target.join("cur")), 0o700);
	assert_eq!(mode(&file), 0o600);
}

/// A message sealed under one key and exported with another cannot be read:
/// the export names it and exits with a failure, rather than finishing as if
/// it were complete.
#[test]
fn a_message_that_cannot_be_decrypted_is_a_failure_not_a_skip() {
	let dir = tempfile::tempdir().expect("tempdir");
	let sealed = MessageCrypto::for_test(b"0123456789abcdef0123456789abcdef");
	mailbox::append(
		dir.path(),
		"alice",
		"INBOX",
		&[],
		b"Subject: hi\r\n\r\nsecret export body\r\n",
		&sealed,
	)
	.expect("append");
	let other = MessageCrypto::for_test(b"fedcba9876543210fedcba9876543210");
	let mut out = Vec::new();
	assert_eq!(
		run(dir.path(), "alice", &other, &mut out),
		ExitCode::FAILURE,
		"a message that cannot be decrypted is a failure"
	);
}

#[test]
fn a_maildir_export_of_a_message_that_cannot_be_decrypted_is_a_failure() {
	let dir = tempfile::tempdir().expect("tempdir");
	let sealed = MessageCrypto::for_test(b"0123456789abcdef0123456789abcdef");
	mailbox::append(
		dir.path(),
		"alice",
		"INBOX",
		&[],
		b"Subject: hi\r\n\r\nsecret export body\r\n",
		&sealed,
	)
	.expect("append");
	let other = MessageCrypto::for_test(b"fedcba9876543210fedcba9876543210");
	let out = tempfile::tempdir().expect("out");
	assert_eq!(
		run_maildir(dir.path(), "alice", &other, out.path()),
		ExitCode::FAILURE,
		"a message that cannot be decrypted is a failure"
	);
}

/// A folders directory that cannot be read makes the export fail and names
/// it, rather than exporting INBOX alone and finishing as if that were the
/// whole account.
#[test]
fn an_unreadable_folders_directory_is_named_and_fails_the_export() {
	use std::os::unix::fs::PermissionsExt;
	// SAFETY: geteuid has no preconditions.
	if unsafe { libc::geteuid() } == 0 {
		eprintln!(
			"SKIPPED an_unreadable_folders_directory_is_named_and_fails_the_export: running as root"
		);
		return;
	}
	let dir = tempfile::tempdir().expect("tempdir");
	deliver(dir.path(), "alice", b"Subject: one\r\n\r\nbody one\r\n");
	mailbox::append(
		dir.path(),
		"alice",
		"Archive",
		&[],
		b"Subject: two\r\n\r\nbody two\r\n",
		&MessageCrypto::disabled(),
	)
	.expect("append");
	let folders = dir.path().join("accounts").join("alice").join("folders");
	std::fs::set_permissions(&folders, std::fs::Permissions::from_mode(0o000)).expect("chmod");
	let mut out = Vec::new();
	let code = run(dir.path(), "alice", &MessageCrypto::disabled(), &mut out);
	let mut failed = Vec::new();
	let names = mailboxes(dir.path(), "alice", &mut failed);
	std::fs::set_permissions(&folders, std::fs::Permissions::from_mode(0o755)).expect("restore");
	assert_eq!(
		code,
		ExitCode::FAILURE,
		"a folders directory that cannot be read is a failure"
	);
	assert_eq!(names, vec!["INBOX".to_string()]);
	assert_eq!(failed.len(), 1, "the folders directory is the one failure");
	assert_eq!(failed[0].name, "folders of alice");
}

/// A folder replaced by a link is not followed: it is named as a failure, and
/// the export exits with one, while the folders that are directories export.
#[cfg(unix)]
#[test]
fn a_folder_replaced_by_a_link_is_named_and_fails_the_export() {
	let dir = tempfile::tempdir().expect("tempdir");
	mailbox::append(
		dir.path(),
		"alice",
		"Work",
		&[],
		b"Subject: one\r\n\r\nbody one\r\n",
		&MessageCrypto::disabled(),
	)
	.expect("append");
	let folders = dir.path().join("accounts").join("alice").join("folders");
	let elsewhere = dir.path().join("elsewhere");
	std::fs::create_dir_all(&elsewhere).expect("mkdir");
	std::os::unix::fs::symlink(&elsewhere, folders.join("Archive")).expect("link");
	let mut out = Vec::new();
	assert_eq!(
		run(dir.path(), "alice", &MessageCrypto::disabled(), &mut out),
		ExitCode::FAILURE,
		"a link among the folders is a failure"
	);
	let mut failed = Vec::new();
	let names = mailboxes(dir.path(), "alice", &mut failed);
	assert_eq!(names, vec!["INBOX".to_string(), "Work".to_string()]);
	assert_eq!(failed.len(), 1, "the link is the one failure");
	assert!(
		failed[0].name.contains("Archive"),
		"the link is named: {}",
		failed[0].name
	);
}

/// Two messages in INBOX, and the paths of their files in index order.
fn two_inbox_messages(data_dir: &Path) -> Vec<std::path::PathBuf> {
	let crypto = MessageCrypto::disabled();
	for body in [
		&b"Subject: one\r\n\r\none\r\n"[..],
		&b"Subject: two\r\n\r\ntwo\r\n"[..],
	] {
		mailbox::append(data_dir, "alice", "INBOX", &[], body, &crypto).expect("append");
	}
	let snapshot = Snapshot::open(data_dir, "alice", "INBOX", &crypto).expect("open");
	snapshot
		.messages()
		.map(|message| snapshot.message_path(message).expect("path"))
		.collect()
}

/// The number of messages in an mbox stream.
fn mbox_messages(out: &[u8]) -> usize {
	String::from_utf8_lossy(out)
		.lines()
		.filter(|line| line.starts_with("From "))
		.count()
}

/// A message the index lists whose file is gone is left out, and the rest of
/// the mailbox is exported and the export succeeds.
#[test]
fn a_message_gone_from_disk_is_left_out_and_the_export_succeeds() {
	let dir = tempfile::tempdir().expect("tempdir");
	let paths = two_inbox_messages(dir.path());
	std::fs::remove_file(&paths[0]).expect("remove");
	let mut out = Vec::new();
	assert_eq!(
		run(dir.path(), "alice", &MessageCrypto::disabled(), &mut out),
		ExitCode::SUCCESS,
		"a message gone from disk made the export fail"
	);
	assert_eq!(mbox_messages(&out), 1);
}

/// A message that exists but cannot be read is a failure, not a skip: the
/// export fails and the other message is still written. Not run as root, since
/// root reads a file whatever its mode.
#[cfg(unix)]
#[test]
fn an_unreadable_message_is_a_failure_and_the_rest_is_exported() {
	use std::os::unix::fs::PermissionsExt;
	// SAFETY: geteuid has no preconditions.
	if unsafe { libc::geteuid() } == 0 {
		eprintln!(
			"SKIPPED an_unreadable_message_is_a_failure_and_the_rest_is_exported: running as root"
		);
		return;
	}
	let dir = tempfile::tempdir().expect("tempdir");
	let paths = two_inbox_messages(dir.path());
	std::fs::set_permissions(&paths[0], std::fs::Permissions::from_mode(0o000)).expect("chmod");
	let mut out = Vec::new();
	let code = run(dir.path(), "alice", &MessageCrypto::disabled(), &mut out);
	std::fs::set_permissions(&paths[0], std::fs::Permissions::from_mode(0o600)).expect("restore");
	assert_eq!(code, ExitCode::FAILURE, "an unreadable message was skipped");
	assert_eq!(
		mbox_messages(&out),
		1,
		"the readable message was not exported"
	);
}
