//! A STORE over more than FLAG_SYNC_EACH_MAX messages syncs the mailbox once,
//! through the batch of flag changes the command opens.

use super::*;

#[cfg(target_os = "linux")]
fn syncfs_calls() -> u32 {
	crate::imap::flags::SYNCFS_CALLS.with(|calls| calls.get())
}

#[cfg(target_os = "linux")]
#[test]
fn a_store_over_seventeen_messages_syncs_the_mailbox_once() {
	let dir = tempfile::tempdir().expect("tempdir");
	for n in 0..17 {
		deliver(
			dir.path(),
			format!("Subject: m{n}\r\n\r\nbody\r\n").as_bytes(),
		);
	}
	let mut session = logged_in(dir.path());
	session.command_line("a1 SELECT INBOX");
	let before = syncfs_calls();
	let response = text(&session.command_line("a2 STORE 1:17 +FLAGS (\\Seen)"));
	assert!(response.contains("a2 OK"), "{response}");
	assert_eq!(syncfs_calls() - before, 1, "one sync for the whole command");
}

/// Append `count` messages to INBOX and return their ids, in order.
fn append_inbox(dir: &std::path::Path, count: usize) -> Vec<uuid::Uuid> {
	(0..count)
		.map(|n| {
			crate::imap::mailbox::append(
				dir,
				"alice",
				"INBOX",
				&[],
				format!("Subject: m{n}\r\n\r\nbody\r\n").as_bytes(),
				&crate::storage::MessageCrypto::disabled(),
			)
			.expect("append")
		})
		.collect()
}

/// Whether each message of INBOX, in order, holds `\Seen` on disk now.
fn seen_on_disk(dir: &std::path::Path) -> Vec<bool> {
	let snapshot = crate::imap::mailbox::Snapshot::open(
		dir,
		"alice",
		"INBOX",
		&crate::storage::MessageCrypto::disabled(),
	)
	.expect("snapshot");
	(1..=snapshot.len() as u32)
		.map(|sequence| {
			snapshot
				.by_sequence(sequence)
				.expect("message")
				.flags
				.contains(&crate::imap::mailbox::Flag::Seen)
		})
		.collect()
}

#[cfg(unix)]
#[test]
fn a_batch_that_fails_at_one_message_keeps_the_eight_before_it_and_refuses() {
	use std::os::unix::fs::PermissionsExt;
	let dir = tempfile::tempdir().expect("tempdir");
	let ids = append_inbox(dir.path(), 18);
	let new_dir = dir.path().join("accounts").join("alice").join("new");
	let sidecar = crate::util::path_component::message_file(
		&new_dir,
		ids[8],
		crate::util::path_component::MessageExt::Flags,
	)
	.expect("sidecar path");
	std::fs::write(&sidecar, "[]").expect("sidecar");
	std::fs::set_permissions(&sidecar, std::fs::Permissions::from_mode(0o000)).expect("chmod");
	if std::fs::read(&sidecar).is_ok() {
		// Running as root: the mode does not stop the read.
		std::fs::set_permissions(&sidecar, std::fs::Permissions::from_mode(0o644))
			.expect("restore");
		return;
	}
	let mut session = logged_in(dir.path());
	session.command_line("a1 SELECT INBOX");
	let response = text(&session.command_line("a2 STORE 1:18 +FLAGS (\\Seen)"));
	std::fs::set_permissions(&sidecar, std::fs::Permissions::from_mode(0o644)).expect("restore");
	assert!(
		response.contains("a2 NO [SERVERBUG] cannot store flags"),
		"{response}"
	);
	let seen = seen_on_disk(dir.path());
	assert_eq!(seen.len(), 18);
	assert!(seen[..8].iter().all(|seen| *seen), "{seen:?}");
	assert!(seen[8..].iter().all(|seen| !seen), "{seen:?}");
}

#[test]
fn a_batch_with_unchanged_since_refuses_the_one_message_changed_meanwhile() {
	let dir = tempfile::tempdir().expect("tempdir");
	append_inbox(dir.path(), 18);
	let mut session = logged_in(dir.path());
	let selected = text(&session.command_line("a1 SELECT INBOX"));
	// Every message is as old as the selection: only the one changed meanwhile is newer.
	let since = selected
		.split("HIGHESTMODSEQ ")
		.nth(1)
		.and_then(|rest| rest.split(']').next())
		.and_then(|modseq| modseq.trim().parse::<u64>().ok())
		.expect("the highest mod-sequence of the selection");
	let mut other = logged_in(dir.path());
	other.command_line("b1 SELECT INBOX");
	let changed = text(&other.command_line("b2 STORE 3 +FLAGS (\\Flagged)"));
	assert!(changed.contains("b2 OK"), "{changed}");
	let response = text(&session.command_line(&format!(
		"a2 STORE 1:18 (UNCHANGEDSINCE {since}) +FLAGS (\\Seen)"
	)));
	assert!(response.contains("[MODIFIED 3]"), "{response}");
	assert!(response.contains("a2 OK"), "{response}");
	let seen = seen_on_disk(dir.path());
	assert!(!seen[2], "the message changed meanwhile keeps its flags");
	assert!(
		seen.iter().enumerate().all(|(n, seen)| n == 2 || *seen),
		"{seen:?}"
	);
}
