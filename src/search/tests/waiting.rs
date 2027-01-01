//! An account whose identifier is not written yet waits: its queue is left as
//! it was and no warning is logged. Any other fault, a missing key included, is
//! told at once when its text changes and otherwise once an hour
//! (`FAULT_EVERY`), until the account works again.

use crate::search::indexer::{self, Told};
use crate::search::pass_tests::{ACCOUNT, WORD, account_root, append, crypto, data_dir};
use crate::search::*;

use std::fs;
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Default)]
struct Sink(Arc<Mutex<Vec<u8>>>);

impl io::Write for Sink {
	fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
		self.0.lock().expect("sink").extend_from_slice(bytes);
		Ok(bytes.len())
	}

	fn flush(&mut self) -> io::Result<()> {
		Ok(())
	}
}

/// Runs `body` with a subscriber at debug level and returns what it logged.
fn logged(body: impl FnOnce()) -> String {
	let sink = Sink::default();
	let writer = sink.clone();
	let subscriber = tracing_subscriber::fmt()
		.with_ansi(false)
		.with_max_level(tracing::Level::DEBUG)
		.with_writer(move || writer.clone())
		.finish();
	crate::cli::trace::capture::keep_callsites_live();
	tracing::subscriber::with_default(subscriber, body);
	let bytes = sink.0.lock().expect("sink").clone();
	String::from_utf8(bytes).expect("utf8")
}

/// The identifier file of [`ACCOUNT`], which the directory store writes.
fn marker(data: &Path) -> std::path::PathBuf {
	data.join("accounts").join(ACCOUNT).join("account.id")
}

/// One tick of the loop for [`ACCOUNT`], as `run` does it.
fn tick(data: &Path, told: &mut Told) {
	tick_with(data, told, &crypto());
}

/// One tick of the loop for [`ACCOUNT`] with `crypto`.
fn tick_with(data: &Path, told: &mut Told, crypto: &MessageCrypto) {
	match indexer::drain_account(data, ACCOUNT, crypto, false) {
		Ok(_) => told.worked(ACCOUNT),
		Err(error) => told.fault(ACCOUNT, &error),
	}
}

/// Puts a directory where the queue lock file goes, in place of any file.
fn jam(lock: &Path) {
	let _ = fs::remove_file(lock);
	fs::create_dir(lock).expect("in the way");
}

fn queue_file(data: &Path) -> std::path::PathBuf {
	segments::dir(account_root(data).as_path()).join("queue")
}

#[test]
fn a_missing_identifier_leaves_the_queue_and_logs_no_warning_over_two_ticks() {
	set_enabled(true);
	let (_dir, data) = data_dir();
	// The first pass builds the index, so the queue is what a pass would take.
	append(&data, "INBOX", "seedword");
	indexer::drain_account(&data, ACCOUNT, &crypto(), false).expect("first pass");
	let id = append(&data, "INBOX", WORD);
	let queue = queue_file(&data);
	let before = fs::read(&queue).expect("queue holds the new message");
	assert!(String::from_utf8_lossy(&before).contains(&id.to_string()));
	fs::remove_file(marker(&data)).expect("the identifier is not written yet");

	let mut told = Told::default();
	let log = logged(|| {
		tick(&data, &mut told);
		tick(&data, &mut told);
	});

	assert_eq!(fs::read(&queue).expect("queue"), before);
	assert!(!queue.with_file_name("queue.taking").exists());
	assert!(!log.contains("search.index_failed"), "{log}");
	assert!(!log.contains("WARN"), "{log}");
	// The wait is noted at debug level, once for the two ticks.
	assert_eq!(log.matches("search.waiting").count(), 1, "{log}");
}

#[test]
fn another_fault_is_logged_once_over_two_ticks_and_again_after_the_account_works() {
	set_enabled(true);
	let (_dir, data) = data_dir();
	append(&data, "INBOX", "seedword");
	indexer::drain_account(&data, ACCOUNT, &crypto(), false).expect("first pass");
	append(&data, "INBOX", WORD);
	// A directory in the way of the queue lock fails every take with an I/O error.
	let lock = queue_file(&data).with_file_name("queue.lock");
	jam(&lock);

	let mut told = Told::default();
	let log = logged(|| {
		tick(&data, &mut told);
		tick(&data, &mut told);
	});
	assert_eq!(log.matches("search.index_failed").count(), 1, "{log}");
	assert!(!log.contains("search.waiting"), "{log}");

	// The account works again: the next fault is told at once.
	fs::remove_dir(&lock).expect("the way is cleared");
	let worked = logged(|| tick(&data, &mut told));
	assert!(!worked.contains("search.index_failed"), "{worked}");
	jam(&lock);
	let again = logged(|| {
		tick(&data, &mut told);
		tick(&data, &mut told);
	});
	assert_eq!(again.matches("search.index_failed").count(), 1, "{again}");
}

#[test]
fn a_missing_key_leaves_the_queue_and_is_told_once_over_two_ticks() {
	set_enabled(true);
	let (_dir, data) = data_dir();
	// The identifier is there; only the key is missing.
	append(&data, "INBOX", "seedword");
	indexer::drain_account(&data, ACCOUNT, &crypto(), false).expect("first pass");
	append(&data, "INBOX", WORD);
	let queue = queue_file(&data);
	let before = fs::read(&queue).expect("queue holds the new message");

	let keyless = MessageCrypto::for_test_keyless();
	let mut told = Told::default();
	let log = logged(|| {
		tick_with(&data, &mut told, &keyless);
		tick_with(&data, &mut told, &keyless);
	});

	assert_eq!(fs::read(&queue).expect("queue"), before);
	assert!(!queue.with_file_name("queue.taking").exists());
	assert_eq!(log.matches("search.index_failed").count(), 1, "{log}");
	assert!(log.contains("no encryption key is loaded"), "{log}");
	assert!(!log.contains("search.waiting"), "{log}");
}

#[test]
fn a_fault_is_told_again_after_an_hour_and_not_before() {
	let now = Instant::now();
	let last = (now, "the same text".to_string());
	assert!(indexer::due(None, "the same text", now));
	assert!(!indexer::due(
		Some(&last),
		"the same text",
		now + Duration::from_secs(59 * 60)
	));
	assert!(indexer::due(
		Some(&last),
		"the same text",
		now + Duration::from_secs(60 * 60)
	));
	assert!(indexer::due(
		Some(&last),
		"the same text",
		now + Duration::from_secs(61 * 60)
	));
	assert!(indexer::due(Some(&last), "another text", now));
}

#[test]
fn a_key_fault_then_an_io_fault_is_told_at_once_with_its_reason() {
	set_enabled(true);
	let (_dir, data) = data_dir();
	append(&data, "INBOX", "seedword");
	indexer::drain_account(&data, ACCOUNT, &crypto(), false).expect("first pass");
	append(&data, "INBOX", WORD);
	let lock = queue_file(&data).with_file_name("queue.lock");

	let mut told = Told::default();
	let keyless = MessageCrypto::for_test_keyless();
	let first = logged(|| tick_with(&data, &mut told, &keyless));
	assert_eq!(first.matches("search.index_failed").count(), 1, "{first}");
	assert!(first.contains("no encryption key is loaded"), "{first}");

	// No success in between: the I/O fault is a different text, so it is told now.
	jam(&lock);
	let second = logged(|| tick(&data, &mut told));
	assert_eq!(second.matches("search.index_failed").count(), 1, "{second}");
	assert!(!second.contains("no encryption key is loaded"), "{second}");
	assert!(second.contains("could not be updated: "), "{second}");
}

#[test]
fn a_fault_of_one_account_is_not_told_again_after_another_account_worked() {
	let mut told = Told::default();
	let log = logged(|| {
		told.fault(ACCOUNT, &SearchError::Io(io::Error::other("disk gone")));
		told.worked("bob");
		told.fault(ACCOUNT, &SearchError::Io(io::Error::other("disk gone")));
	});
	assert_eq!(log.matches("search.index_failed").count(), 1, "{log}");
}

#[cfg(unix)]
#[test]
fn an_identifier_symlink_to_a_missing_file_is_an_io_fault_not_a_wait() {
	set_enabled(true);
	let (_dir, data) = data_dir();
	let target = data.join("no-such-identifier");
	fs::remove_file(marker(&data)).expect("the identifier is written by data_dir");
	std::os::unix::fs::symlink(&target, marker(&data)).expect("symlink");
	let root = account_root(&data);
	let result = Keying::for_account(&root, &crypto());
	assert!(
		matches!(result, Err(SearchError::Io(_))),
		"{:?}",
		result.err()
	);
}

#[test]
fn an_identifier_of_zero_bytes_is_an_io_fault_not_a_wait() {
	set_enabled(true);
	let (_dir, data) = data_dir();
	// A write cut short leaves the identifier file empty.
	fs::write(marker(&data), b"").expect("empty identifier");
	let root = account_root(&data);
	let result = Keying::for_account(&root, &crypto());
	assert!(
		matches!(result, Err(SearchError::Io(_))),
		"{:?}",
		result.err()
	);
}

/// The name and bytes of every file under `dir`, sorted by name.
fn files_under(dir: &Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
	let mut found = Vec::new();
	for entry in fs::read_dir(dir).expect("index folder") {
		let path = entry.expect("entry").path();
		if path.is_dir() {
			found.extend(files_under(&path));
		} else {
			let bytes = fs::read(&path).expect("file");
			found.push((path, bytes));
		}
	}
	found.sort();
	found
}

#[test]
fn a_pending_rebuild_is_kept_and_the_index_is_untouched_without_a_key() {
	set_enabled(true);
	let (_dir, data) = data_dir();
	append(&data, "INBOX", "seedword");
	indexer::drain_account(&data, ACCOUNT, &crypto(), false).expect("first pass");
	append(&data, "INBOX", WORD);
	let root = account_root(&data);
	rebuild::request(root.as_path()).expect("rebuild requested");
	let before = files_under(&segments::dir(root.as_path()));
	assert!(!before.is_empty(), "the index has files");

	let keyless = MessageCrypto::for_test_keyless();
	let result = indexer::drain_account(&data, ACCOUNT, &keyless, false);
	assert!(
		matches!(result, Err(SearchError::NoKey)),
		"{:?}",
		result.err()
	);

	assert!(rebuild::pending(root.as_path()));
	assert_eq!(files_under(&segments::dir(root.as_path())), before);
}
