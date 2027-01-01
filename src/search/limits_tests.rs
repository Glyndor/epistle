//! The sizes past which a search scans, what the queue and the pending job
//! leave to it, and what the log says about an account.

use super::pass_tests::{ACCOUNT, WORD, account_root, append, crypto, data_dir};
use super::*;

use std::cell::Cell;
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use uuid::Uuid;

use crate::imap::command::SearchKey;

fn far() -> Instant {
	Instant::now() + Duration::from_secs(60)
}

fn found(data: &std::path::Path, word: &str) -> Option<HashSet<Uuid>> {
	query::text_candidates(&account_root(data), &crypto(), &[word])
}

/// A built index over `count` messages holding [`WORD`].
fn built(count: usize) -> (tempfile::TempDir, std::path::PathBuf, Vec<Uuid>) {
	set_enabled(true);
	let (dir, data) = data_dir();
	let ids = (0..count).map(|_| append(&data, "INBOX", WORD)).collect();
	indexer::drain_account(&data, ACCOUNT, &crypto(), false).expect("pass");
	(dir, data, ids)
}

#[test]
fn queue_files_past_the_bound_leave_the_search_to_the_scan() {
	let (_dir, data, _) = built(1);
	append(&data, "INBOX", WORD);
	assert!(found(&data, WORD).is_some());
	query::SEARCHED_BYTES.set(10);
	assert_eq!(found(&data, WORD), None);
}

#[test]
fn missed_names_past_the_bound_leave_the_search_to_the_scan() {
	let (_dir, data, _) = built(1);
	let root = account_root(&data);
	missed::write(root.as_path(), &["INBOX".to_string()]).expect("missed");
	assert!(found(&data, WORD).is_some());
	query::SEARCHED_BYTES.set(3);
	assert_eq!(found(&data, WORD), None);
}

#[test]
fn missed_mailboxes_are_collected_only_within_the_count_and_the_deadline() {
	let (_dir, data, ids) = built(2);
	let root = account_root(&data);
	missed::write(root.as_path(), &["INBOX".to_string()]).expect("missed");
	let unopened = |most, deadline| missed::unopened(&root, &crypto(), most, deadline);
	assert_eq!(unopened(2, far()).map(|found| found.len()), Some(ids.len()));
	assert_eq!(unopened(1, far()), None);
	assert_eq!(unopened(2, Instant::now()), None);
}

#[test]
fn a_take_that_was_cut_off_alone_is_still_pending() {
	let dir = tempfile::tempdir().expect("tempdir");
	let id = Uuid::from_u128(9);
	let index = segments::dir(dir.path());
	std::fs::create_dir_all(&index).expect("dir");
	std::fs::write(index.join("queue.taking"), format!("{id} INBOX\n")).expect("taking");
	assert_eq!(queue::pending_ids(dir.path()).expect("pending"), vec![id]);
}

#[test]
fn a_switched_off_or_too_large_account_gets_no_queue() {
	set_enabled(true);
	for marker in [segments::DISABLED, segments::TOO_LARGE] {
		let dir = tempfile::tempdir().expect("tempdir");
		let index = segments::dir(dir.path());
		std::fs::create_dir_all(&index).expect("dir");
		segments::put_marker(dir.path(), marker).expect("marker");
		queue::push(
			dir.path(),
			ACCOUNT,
			queue::Lane::Pending,
			Uuid::from_u128(1),
			"INBOX",
		)
		.expect("push");
		assert!(!index.join("queue").exists(), "{marker}");
	}
}

#[test]
fn a_pending_job_leaves_the_rest_of_its_list_to_the_scan() {
	let (_dir, data, _) = built(1);
	let root = account_root(&data);
	let ids: Vec<Uuid> = (1..=3).map(Uuid::from_u128).collect();
	rebuild::request(root.as_path()).expect("job");
	let index = segments::dir(root.as_path());
	let list: String = ids.iter().map(|id| format!("{id} INBOX\n")).collect();
	std::fs::write(index.join("rebuild.list"), list).expect("list");
	std::fs::write(index.join("rebuild.state"), "1").expect("state");
	assert_eq!(
		rebuild::uncovered(root.as_path()).expect("uncovered"),
		ids[1..]
	);
	let proposed = found(&data, WORD).expect("open");
	assert!(ids[1..].iter().all(|id| proposed.contains(id)));
}

#[test]
fn more_matches_than_the_cap_leave_the_search_to_the_scan() {
	let (_dir, data, _) = built(2);
	let index = Index::open(&account_root(&data), &crypto())
		.expect("open")
		.expect("an index");
	let capped = index.candidates(&fold(WORD), far(), 1).expect("candidates");
	assert!(capped.is_none());
}

#[test]
fn a_boolean_key_keeps_every_message_it_can_match() {
	set_enabled(true);
	let (_dir, data) = data_dir();
	let alpha = append(&data, "INBOX", "alpha");
	let beta = append(&data, "INBOX", "beta");
	let both = append(&data, "INBOX", "alpha beta");
	indexer::drain_account(&data, ACCOUNT, &crypto(), false).expect("pass");
	let text = |word: &str| SearchKey::Text(word.to_string());
	let plan = |key| {
		query::index_imap_candidates(
			&account_root(&data),
			&crypto(),
			&[key],
			&[alpha, beta, both],
			far(),
		)
	};
	let either = SearchKey::Or(Box::new(text("alpha")), Box::new(text("beta")));
	if let Some(proposed) = plan(either) {
		assert!([alpha, beta, both].iter().all(|id| proposed.contains(id)));
	}
	let all = SearchKey::And(vec![text("alpha"), text("beta")]);
	assert!(plan(all).expect("narrowed").contains(&both));
}

#[test]
fn a_sender_searched_in_its_address_form_is_proposed() {
	set_enabled(true);
	let (_dir, data) = data_dir();
	let id = crate::imap::mailbox::append(
		&data,
		ACCOUNT,
		"INBOX",
		&[],
		b"From: \"Doe, Ann\" <ann@z.test>\r\nSubject: s\r\n\r\nx\r\n",
		&crypto(),
	)
	.expect("append");
	indexer::drain_account(&data, ACCOUNT, &crypto(), false).expect("pass");
	let proposed = found(&data, "ann <ann@z.test>").expect("open");
	assert!(proposed.contains(&id));
}

#[test]
fn a_queued_message_deleted_before_the_pass_is_skipped() {
	set_enabled(true);
	let (_dir, data) = data_dir();
	let id = append(&data, "INBOX", WORD);
	let mut pending = vec![data.clone()];
	let mut removed = 0;
	while let Some(dir) = pending.pop() {
		for entry in std::fs::read_dir(dir).expect("dir") {
			let path = entry.expect("entry").path();
			if path.is_dir() {
				pending.push(path);
			} else if path.extension().is_some_and(|found| found == "eml") {
				std::fs::remove_file(path).expect("remove");
				removed += 1;
			}
		}
	}
	assert_eq!(removed, 1, "{id}");
	indexer::drain_account(&data, ACCOUNT, &crypto(), false).expect("pass");
}

#[test]
fn inspect_counts_live_messages_and_those_still_queued() {
	let (_dir, data, ids) = built(2);
	let root = account_root(&data);
	write(&root, &crypto(), &[Entry::Tombstone { id: ids[0] }]).expect("tombstone");
	append(&data, "INBOX", WORD);
	let inspection = rebuild::inspect(&root, &crypto()).expect("inspect");
	assert_eq!((inspection.messages, inspection.behind), (1, 1));
}

/// One pending line of the shortest kind: a 36-byte id, a mailbox and a newline.
fn pending_line(n: u128) -> String {
	format!("{} INBOX\n", Uuid::from_u128(n))
}

#[test]
fn a_take_file_and_a_live_queue_that_sum_to_the_bound_are_taken() {
	let dir = tempfile::tempdir().expect("tempdir");
	let index = segments::dir(dir.path());
	std::fs::create_dir_all(&index).expect("dir");
	let bound = queue::MAX_LINES as usize * 37;
	let filler = "\n".repeat(bound - pending_line(1).len());
	std::fs::write(index.join("queue.taking"), filler).expect("taking");
	std::fs::write(index.join("queue"), pending_line(1)).expect("live");
	let taken = queue::take(dir.path(), queue::Lane::Pending).expect("taken at the bound");
	assert_eq!(taken.len(), 1);
}

#[test]
fn a_take_one_line_past_the_bound_is_refused_as_full() {
	let dir = tempfile::tempdir().expect("tempdir");
	let index = segments::dir(dir.path());
	std::fs::create_dir_all(&index).expect("dir");
	let bound = queue::MAX_LINES as usize * 37;
	let filler = "\n".repeat(bound - pending_line(1).len());
	std::fs::write(index.join("queue.taking"), filler).expect("taking");
	std::fs::write(
		index.join("queue"),
		format!("{}{}", pending_line(1), pending_line(2)),
	)
	.expect("live");
	assert!(matches!(
		queue::take(dir.path(), queue::Lane::Pending),
		Err(SearchError::Full)
	));
}

#[test]
fn a_pass_stopped_after_its_first_removal_batch_keeps_the_take_file() {
	// The indexer's batch size is private to its module; one batch and one line.
	const FIRST_BATCH: usize = 500;
	set_enabled(true);
	let (_dir, data) = data_dir();
	let root = account_root(&data);
	let ids: Vec<Uuid> = (0..=FIRST_BATCH)
		.map(|_| append(&data, "INBOX", WORD))
		.collect();
	indexer::drain_account(&data, ACCOUNT, &crypto(), false).expect("index");
	for id in &ids {
		queue::remove_for_account(&data, ACCOUNT, *id);
	}
	// Asked once before the removals, once before each batch. The third ask,
	// before the second batch, answers yes: the first batch is already written.
	let asked = Cell::new(0);
	let stop = || {
		asked.set(asked.get() + 1);
		asked.get() > 2
	};
	let mut pace = indexer::Pace::default();
	indexer::drain_account_until(&data, ACCOUNT, &crypto(), false, &mut pace, &stop)
		.expect("stopped");
	let taking = segments::dir(root.as_path()).join("removed.taking");
	assert!(
		taking.exists(),
		"the taken lines stay until the pass finishes"
	);
	let left = found(&data, WORD).expect("index");
	assert_eq!(left, HashSet::from([ids[FIRST_BATCH]]));

	indexer::drain_account(&data, ACCOUNT, &crypto(), false).expect("next pass");
	assert!(!taking.exists());
	assert_eq!(found(&data, WORD), Some(HashSet::new()));
}

#[derive(Clone, Default)]
struct Sink(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Sink {
	fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
		self.0.lock().expect("sink").extend_from_slice(bytes);
		Ok(bytes.len())
	}

	fn flush(&mut self) -> std::io::Result<()> {
		Ok(())
	}
}

#[test]
fn a_full_or_failing_queue_is_logged_without_the_account_name() {
	set_enabled(true);
	let (_dir, data) = data_dir();
	let index = segments::dir(account_root(&data).as_path());
	std::fs::create_dir_all(&index).expect("dir");
	let sink = Sink::default();
	let writer = sink.clone();
	let subscriber = tracing_subscriber::fmt()
		.with_ansi(false)
		.with_writer(move || writer.clone())
		.finish();
	crate::cli::trace::capture::keep_callsites_live();
	tracing::subscriber::with_default(subscriber, || {
		let full = std::fs::File::create(index.join("queue")).expect("queue");
		full.set_len(16 * 1024 * 1024).expect("size");
		queue::enqueue_for_account(&data, ACCOUNT, "INBOX", Uuid::from_u128(1));
		std::fs::remove_file(index.join("queue")).expect("remove");
		std::fs::create_dir(index.join("queue")).expect("in the way");
		queue::enqueue_for_account(&data, ACCOUNT, "INBOX", Uuid::from_u128(2));
	});
	let logged = String::from_utf8(sink.0.lock().expect("sink").clone()).expect("utf8");
	assert!(logged.contains("search.queue_full"), "{logged}");
	assert!(logged.contains("search.enqueue_failed"), "{logged}");
	assert!(!logged.contains(ACCOUNT), "{logged}");
}
