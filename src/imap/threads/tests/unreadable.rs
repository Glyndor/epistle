//! A message whose read failed is read again by a pass a minute later, and
//! not by one before it.

use std::time::{Duration, Instant};

use super::*;
use crate::imap::threads::disk::counts;

/// One pass over the threads of alice at `at`, which reads what is due.
fn pass_at(dir: &Path, crypto: &MessageCrypto, at: Instant) {
	store::with_at(dir, "alice", crypto, &Wait::default(), at, |_| Ok(())).expect("pass");
}

/// The lines of the lookup file, which hold the keys of the messages.
fn keyed_lines(dir: &Path) -> usize {
	std::fs::read_to_string(file(dir, ".thread_keys"))
		.expect("lookup")
		.lines()
		.skip(1)
		.count()
}

#[test]
fn a_failed_read_is_tried_again_a_minute_later_and_not_before() {
	let (dir, crypto) = plain();
	let first = append(dir.path(), &message("1", "Plan", ""), &crypto);
	let eml = dir
		.path()
		.join("accounts/alice/new")
		.join(format!("{first}.eml"));
	let raw = std::fs::read(&eml).expect("message");
	// The read fails while a directory stands at the name of the file, and
	// the lookup file is gone, so the message has no keys to read.
	std::fs::remove_file(&eml).expect("remove");
	std::fs::create_dir(&eml).expect("directory in the file's place");
	std::fs::remove_file(file(dir.path(), ".thread_keys")).expect("keys");
	let start = Instant::now();

	counts::reset();
	pass_at(dir.path(), &crypto, start);
	assert_eq!(counts::reads(), 1, "the first pass reads the message");
	assert_eq!(keyed_lines(dir.path()), 0);

	// The file is put right; a pass before the minute does not read it.
	std::fs::remove_dir(&eml).expect("remove the directory");
	std::fs::write(&eml, &raw).expect("restore");
	counts::reset();
	pass_at(dir.path(), &crypto, start + Duration::from_secs(30));
	assert_eq!(counts::reads(), 0, "a pass before the minute reads nothing");
	assert_eq!(keyed_lines(dir.path()), 0);

	// A pass after the minute reads it and saves its keys.
	counts::reset();
	pass_at(dir.path(), &crypto, start + Duration::from_secs(61));
	assert_eq!(counts::reads(), 1, "a pass after the minute reads it");
	assert_eq!(keyed_lines(dir.path()), 1);

	// A reply that references the message joins its thread, from the keys
	// read again.
	let reply = append(dir.path(), &message("2", "Re: Plan", "<1@x>"), &crypto);
	assert_eq!(saved(dir.path(), reply, &crypto), Some(first));
}
