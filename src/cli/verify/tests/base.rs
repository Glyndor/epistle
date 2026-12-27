use super::*;

#[test]
fn clean_store_reports_no_problems() {
	let dir = tempfile::tempdir().expect("tempdir");
	mailbox::append(
		dir.path(),
		"alice",
		"INBOX",
		&[Flag::Seen],
		b"Subject: x\r\n\r\nbody",
		&MessageCrypto::disabled(),
	)
	.expect("append");
	mailbox::append(
		dir.path(),
		"alice",
		"Archive",
		&[],
		b"Subject: y\r\n\r\nbody",
		&MessageCrypto::disabled(),
	)
	.expect("append");
	let mut out = Vec::new();
	assert_eq!(
		run(dir.path(), &MessageCrypto::disabled(), false, &mut out),
		ExitCode::SUCCESS
	);
	let report = String::from_utf8(out).expect("utf8");
	assert!(report.contains("2 messages: 0 problems"), "{report}");
}

#[test]
fn detects_bad_files() {
	let dir = tempfile::tempdir().expect("tempdir");
	let inbox = dir.path().join("accounts").join("alice").join("new");
	std::fs::create_dir_all(&inbox).expect("mkdir");
	// Non-UUID filename.
	std::fs::write(inbox.join("not-a-uuid.eml"), b"Subject: x\r\n\r\nb").expect("write");
	// Valid UUID but no header/body separator.
	let bad = uuid::Uuid::now_v7();
	std::fs::write(inbox.join(format!("{bad}.eml")), b"no separator here").expect("write");
	// Orphaned flags (no matching message).
	let orphan = uuid::Uuid::now_v7();
	std::fs::write(inbox.join(format!("{orphan}.flags")), b"[\"\\\\Seen\"]").expect("write");

	let mut out = Vec::new();
	assert_eq!(
		run(dir.path(), &MessageCrypto::disabled(), false, &mut out),
		ExitCode::FAILURE
	);
	let report = String::from_utf8(out).expect("utf8");
	assert!(report.contains("not a UUID"), "{report}");
	assert!(report.contains("no header/body separator"), "{report}");
	assert!(report.contains("orphaned flags"), "{report}");
}

#[test]
fn missing_accounts_dir_is_ok() {
	let dir = tempfile::tempdir().expect("tempdir");
	let mut out = Vec::new();
	assert_eq!(
		run(dir.path(), &MessageCrypto::disabled(), false, &mut out),
		ExitCode::SUCCESS
	);
}

#[test]
fn an_account_without_mail_is_not_a_problem() {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::create_dir_all(dir.path().join("accounts").join("alice")).expect("mkdir");
	let mut out = Vec::new();
	assert_eq!(
		run(dir.path(), &MessageCrypto::disabled(), false, &mut out),
		ExitCode::SUCCESS
	);
	let report = String::from_utf8(out).expect("utf8");
	assert!(
		report.contains("1 accounts, 0 messages: 0 problems"),
		"{report}"
	);
}

#[test]
fn a_folder_that_cannot_be_read_is_a_problem() {
	use std::os::unix::fs::PermissionsExt;
	// SAFETY: geteuid has no preconditions.
	if unsafe { libc::geteuid() } == 0 {
		eprintln!("SKIPPED a_folder_that_cannot_be_read_is_a_problem: running as root");
		return;
	}
	let dir = tempfile::tempdir().expect("tempdir");
	mailbox::append(
		dir.path(),
		"alice",
		"Archive",
		&[],
		b"Subject: y\r\n\r\nbody",
		&MessageCrypto::disabled(),
	)
	.expect("append");
	let folders = dir.path().join("accounts").join("alice").join("folders");
	let archive = std::fs::read_dir(&folders)
		.expect("folders")
		.flatten()
		.map(|entry| entry.path())
		.next()
		.expect("the folder");
	std::fs::set_permissions(&archive, std::fs::Permissions::from_mode(0o000)).expect("chmod");
	let mut out = Vec::new();
	let code = run(dir.path(), &MessageCrypto::disabled(), false, &mut out);
	std::fs::set_permissions(&archive, std::fs::Permissions::from_mode(0o755)).expect("restore");
	assert_eq!(
		code,
		ExitCode::FAILURE,
		"a folder that cannot be read is a problem"
	);
	let report = String::from_utf8(out).expect("utf8");
	assert!(report.contains("Archive"), "the folder is named: {report}");
}

#[test]
fn an_accounts_directory_that_cannot_be_read_is_a_problem() {
	use std::os::unix::fs::PermissionsExt;
	// SAFETY: geteuid has no preconditions.
	if unsafe { libc::geteuid() } == 0 {
		eprintln!(
			"SKIPPED an_accounts_directory_that_cannot_be_read_is_a_problem: running as root"
		);
		return;
	}
	let dir = tempfile::tempdir().expect("tempdir");
	let accounts = dir.path().join("accounts");
	std::fs::create_dir_all(accounts.join("alice")).expect("mkdir");
	std::fs::set_permissions(&accounts, std::fs::Permissions::from_mode(0o000)).expect("chmod");
	let mut out = Vec::new();
	let code = run(dir.path(), &MessageCrypto::disabled(), false, &mut out);
	std::fs::set_permissions(&accounts, std::fs::Permissions::from_mode(0o755)).expect("restore");
	assert_eq!(
		code,
		ExitCode::FAILURE,
		"an accounts directory that cannot be read is a problem"
	);
	let report = String::from_utf8(out).expect("utf8");
	assert!(
		report.contains("accounts"),
		"the directory is named: {report}"
	);
}

/// An `accounts` that is a regular file is a problem named as unreadable, not
/// a missing directory: the check runs as any user, root included.
#[test]
fn an_accounts_path_that_is_a_file_is_a_problem() {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::write(dir.path().join("accounts"), b"not a directory").expect("write");
	let mut out = Vec::new();
	let code = run(dir.path(), &MessageCrypto::disabled(), true, &mut out);
	assert_eq!(
		code,
		ExitCode::FAILURE,
		"a file where accounts belongs was accepted"
	);
	let report: serde_json::Value = serde_json::from_slice(&out).expect("json");
	let problems = report["problems"].as_array().expect("problems");
	assert!(
		problems.iter().any(|problem| problem
			.as_str()
			.is_some_and(|text| text.contains("accounts: unreadable"))),
		"{report}"
	);
}

/// A `folders` that is a regular file is a problem named as unreadable.
#[test]
fn a_folders_path_that_is_a_file_is_a_problem() {
	let dir = tempfile::tempdir().expect("tempdir");
	let alice = dir.path().join("accounts").join("alice");
	std::fs::create_dir_all(&alice).expect("mkdir");
	std::fs::write(alice.join("folders"), b"not a directory").expect("write");
	let mut out = Vec::new();
	let code = run(dir.path(), &MessageCrypto::disabled(), true, &mut out);
	assert_eq!(
		code,
		ExitCode::FAILURE,
		"a file where folders belongs was accepted"
	);
	let report: serde_json::Value = serde_json::from_slice(&out).expect("json");
	let problems = report["problems"].as_array().expect("problems");
	assert!(
		problems.iter().any(|problem| problem
			.as_str()
			.is_some_and(|text| text.contains("folders: unreadable"))),
		"{report}"
	);
}
