//! How the thread of an appended message is saved, by the way it is filed: a
//! required thread that cannot be saved stores nothing, a required one answers
//! the thread it was given, and a delivered one answers none.

use uuid::Uuid;

use crate::imap::changelog;
use crate::imap::mailbox::{Arrival, Filing, append, append_filed};
use crate::imap::threads::{self, Threads};
use crate::storage::MessageCrypto;

/// A data directory with the account of alice, and plain storage.
fn setup() -> (tempfile::TempDir, MessageCrypto) {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::create_dir_all(dir.path().join("accounts").join("alice")).expect("mkdir");
	(dir, MessageCrypto::disabled())
}

fn required<'a>(source: Option<Uuid>, wait: &'a threads::Wait) -> Arrival<'a> {
	Arrival {
		date: None,
		filing: Filing::Required { source, wait },
	}
}

#[test]
fn a_required_thread_that_cannot_be_saved_stores_nothing_and_journals_nothing() {
	let (dir, crypto) = setup();
	let account_root = dir.path().join("accounts").join("alice");
	// A directory in the way makes the thread file unreadable.
	std::fs::create_dir(account_root.join(".threads")).expect("in the way");
	let before = changelog::current(&account_root).expect("position");
	let wait = threads::Wait::default();
	let error = append_filed(
		dir.path(),
		"alice",
		"INBOX",
		&[],
		required(None, &wait),
		b"Subject: Re: Plan\r\nMessage-ID: <2@x>\r\nReferences: <1@x>\r\n\r\nbody\r\n",
		&crypto,
	)
	.expect_err("refused");
	assert!(threads::is_unsaved(&error), "{error}");
	assert_eq!(changelog::current(&account_root).expect("position"), before);
	for name in ["new", "tmp"] {
		let entries = std::fs::read_dir(account_root.join(name)).map_or(0, |found| found.count());
		assert_eq!(entries, 0, "{name} holds a message");
	}
}

#[test]
fn a_required_reply_answers_its_parents_thread_and_a_delivered_one_answers_none() {
	let (dir, crypto) = setup();
	let plan = append(
		dir.path(),
		"alice",
		"INBOX",
		&[],
		b"Subject: Plan\r\nMessage-ID: <1@x>\r\n\r\nbody\r\n",
		&crypto,
	)
	.expect("plan");
	let wait = threads::Wait::default();
	let (required_id, answered) = append_filed(
		dir.path(),
		"alice",
		"INBOX",
		&[],
		required(None, &wait),
		b"Subject: Re: Plan\r\nMessage-ID: <2@x>\r\nReferences: <1@x>\r\n\r\nbody\r\n",
		&crypto,
	)
	.expect("required");
	assert_eq!(answered, Some(plan));
	let (delivered_id, none) = append_filed(
		dir.path(),
		"alice",
		"INBOX",
		&[],
		Arrival {
			date: None,
			filing: Filing::Delivered,
		},
		b"Subject: Re: Plan\r\nMessage-ID: <3@x>\r\nReferences: <1@x>\r\n\r\nbody\r\n",
		&crypto,
	)
	.expect("delivered");
	assert_eq!(none, None);
	threads::forget_cache();
	let saved = Threads::current(dir.path(), "alice", &crypto).expect("threads");
	assert_eq!(saved.of(required_id), Some(plan));
	assert_eq!(saved.of(delivered_id), Some(plan));
}

#[test]
fn a_required_copy_answers_and_keeps_the_thread_of_its_source_whatever_its_headers() {
	let (dir, crypto) = setup();
	let source = append(
		dir.path(),
		"alice",
		"INBOX",
		&[],
		b"Subject: Plan\r\nMessage-ID: <1@x>\r\n\r\nbody\r\n",
		&crypto,
	)
	.expect("source");
	let wait = threads::Wait::default();
	let (copy, answered) = append_filed(
		dir.path(),
		"alice",
		"INBOX",
		&[],
		required(Some(source), &wait),
		b"Subject: Invoice\r\n\r\nbody\r\n",
		&crypto,
	)
	.expect("copy");
	assert_eq!(answered, Some(source));
	threads::forget_cache();
	let saved = Threads::current(dir.path(), "alice", &crypto).expect("threads");
	assert_eq!(saved.of(copy), Some(source));
}

#[cfg(unix)]
#[test]
fn a_delivered_message_that_is_not_stored_leaves_no_thread_record() {
	use std::os::unix::fs::PermissionsExt;
	let (dir, crypto) = setup();
	let account_root = dir.path().join("accounts").join("alice");
	let first = b"Subject: Plan\r\nMessage-ID: <1@x>\r\n\r\nbody\r\n";
	append(dir.path(), "alice", "INBOX", &[], first, &crypto).expect("first append");
	let records = || {
		std::fs::read_to_string(account_root.join(".threads"))
			.map(|text| text.lines().skip(1).count())
			.unwrap_or(0)
	};
	let before = records();
	let new_dir = account_root.join("new");
	std::fs::set_permissions(&new_dir, std::fs::Permissions::from_mode(0o555)).expect("chmod");
	if std::fs::File::create(new_dir.join(".probe")).is_ok() {
		// Running as root: the mode does not stop the write.
		let _ = std::fs::remove_file(new_dir.join(".probe"));
		std::fs::set_permissions(&new_dir, std::fs::Permissions::from_mode(0o755))
			.expect("restore");
		return;
	}
	let failed = append_filed(
		dir.path(),
		"alice",
		"INBOX",
		&[],
		Arrival {
			date: None,
			filing: Filing::Delivered,
		},
		b"Subject: Plan\r\nMessage-ID: <2@x>\r\n\r\nbody\r\n",
		&crypto,
	);
	std::fs::set_permissions(&new_dir, std::fs::Permissions::from_mode(0o755)).expect("restore");
	assert!(failed.is_err(), "the message is not stored");
	assert_eq!(
		records(),
		before,
		"no record is left for the message that was not stored"
	);
}
