//! Paging the delivery log newest record first.

use std::fs::OpenOptions;
use std::io::Write;

use super::*;
use crate::storage::DeliveryOutcome;

/// 2023-11-14 at 12:00 UTC.
const NOON: u64 = 1_699_963_200;
const DAY: u64 = 86_400;

fn record(time: u64, recipient: &str) -> DeliveryRecord {
	DeliveryRecord {
		time,
		spool_id: uuid::Uuid::now_v7(),
		account: Some("alice".into()),
		from: "alice@example.org".into(),
		recipient: recipient.into(),
		outcome: DeliveryOutcome::Delivered,
		remote: None,
		reply: None,
		attempt: 1,
		extra: Default::default(),
		class: Default::default(),
	}
}

fn append(log: &DeliveryLog, records: &[(u64, &str)]) {
	for (time, recipient) in records {
		log.append(&record(*time, recipient)).expect("append");
	}
}

fn names(records: &[DeliveryRecord]) -> Vec<&str> {
	records
		.iter()
		.map(|record| record.recipient.as_str())
		.collect()
}

/// Every page from the newest on, `limit` records at a time.
fn pages(log: &DeliveryLog, limit: usize, bound: ReadBound) -> Vec<Vec<String>> {
	let mut found = Vec::new();
	let mut from = None;
	loop {
		let page = log
			.page(limit, (None, None), from.as_ref(), bound, |_, _| true)
			.expect("page");
		found.push(
			page.records
				.iter()
				.map(|record| record.recipient.clone())
				.collect(),
		);
		match page.next {
			Some(next) => from = Some(next),
			None => return found,
		}
		assert!(found.len() < 100, "the walk must end: {found:?}");
	}
}

#[test]
fn pages_run_newest_first_within_a_day_and_across_days() {
	let dir = tempfile::tempdir().expect("tempdir");
	let log = DeliveryLog::open(dir.path(), 30);
	append(
		&log,
		&[
			(NOON - DAY, "a"),
			(NOON - DAY + 1, "b"),
			(NOON, "c"),
			(NOON + 1, "d"),
			(NOON + 2, "e"),
		],
	);
	assert_eq!(
		pages(&log, 2, ReadBound::PER_REQUEST),
		[vec!["e", "d"], vec!["c", "b"], vec!["a"]]
	);
}

#[test]
fn a_page_that_ends_on_the_last_match_has_no_position() {
	let dir = tempfile::tempdir().expect("tempdir");
	let log = DeliveryLog::open(dir.path(), 30);
	append(&log, &[(NOON, "other"), (NOON + 1, "a"), (NOON + 2, "b")]);
	let page = log
		.page(
			2,
			(None, None),
			None,
			ReadBound::PER_REQUEST,
			|record, _| record.recipient != "other",
		)
		.expect("page");
	assert_eq!(names(&page.records), ["b", "a"]);
	assert_eq!(page.next, None);
}

#[test]
fn a_record_appended_while_paging_is_not_in_an_older_page() {
	let dir = tempfile::tempdir().expect("tempdir");
	let log = DeliveryLog::open(dir.path(), 30);
	append(&log, &[(NOON, "a"), (NOON + 1, "b"), (NOON + 2, "c")]);
	let first = log
		.page(2, (None, None), None, ReadBound::PER_REQUEST, |_, _| true)
		.expect("page");
	assert_eq!(names(&first.records), ["c", "b"]);
	append(&log, &[(NOON + 3, "late"), (NOON + DAY, "tomorrow")]);
	let second = log
		.page(
			2,
			(None, None),
			first.next.as_ref(),
			ReadBound::PER_REQUEST,
			|_, _| true,
		)
		.expect("page");
	assert_eq!(names(&second.records), ["a"]);
	assert_eq!(second.next, None);
	let fresh = log.newest(2, (None, None), |_| true).expect("newest");
	assert_eq!(names(&fresh), ["tomorrow", "late"]);
}

#[test]
fn a_position_in_a_swept_day_ends_the_listing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let log = DeliveryLog::open(dir.path(), 1);
	append(
		&log,
		&[(NOON - DAY, "a"), (NOON - DAY + 1, "b"), (NOON, "c")],
	);
	let first = log
		.page(2, (None, None), None, ReadBound::PER_REQUEST, |_, _| true)
		.expect("page");
	assert_eq!(names(&first.records), ["c", "b"]);
	assert_eq!(log.sweep(NOON + DAY).expect("sweep"), 1);
	let second = log
		.page(
			2,
			(None, None),
			first.next.as_ref(),
			ReadBound::PER_REQUEST,
			|_, _| true,
		)
		.expect("page");
	assert!(second.records.is_empty());
	assert_eq!(second.next, None);
}

#[test]
fn a_bound_on_lines_or_bytes_gives_short_pages_that_reach_the_end() {
	let dir = tempfile::tempdir().expect("tempdir");
	let log = DeliveryLog::open(dir.path(), 30);
	append(
		&log,
		&[
			(NOON - DAY, "a"),
			(NOON, "b"),
			(NOON + 1, "c"),
			(NOON + 2, "d"),
		],
	);
	let by_lines = ReadBound {
		lines: 3,
		bytes: u64::MAX,
	};
	assert_eq!(pages(&log, 10, by_lines), [vec!["d", "c", "b"], vec!["a"]]);
	let by_bytes = ReadBound {
		lines: u64::MAX,
		bytes: 1,
	};
	assert_eq!(
		pages(&log, 10, by_bytes),
		[vec!["d"], vec!["c"], vec!["b"], vec!["a"]]
	);
}

#[test]
fn a_line_that_is_skipped_does_not_move_the_position() {
	let dir = tempfile::tempdir().expect("tempdir");
	let log = DeliveryLog::open(dir.path(), 30);
	append(&log, &[(NOON, "a"), (NOON + 1, "b")]);
	let mut file = OpenOptions::new()
		.append(true)
		.open(dir.path().join("deliverylog/2023-11-14.jsonl"))
		.expect("open");
	let mut junk = b"not a record\n\n".to_vec();
	junk.extend(std::iter::repeat_n(b'x', MAX_LINE_BYTES + 100_000));
	junk.push(b'\n');
	file.write_all(&junk).expect("write");
	append(&log, &[(NOON + 2, "c")]);
	file.write_all(b"{\"time\":").expect("a line half written");
	assert_eq!(
		pages(&log, 1, ReadBound::PER_REQUEST),
		[vec!["c"], vec!["b"], vec!["a"]]
	);
}

#[test]
fn lines_are_read_backwards_across_blocks() {
	let dir = tempfile::tempdir().expect("tempdir");
	let path = dir.path().join("lines");
	let long = "y".repeat(200_000);
	let exact = "z".repeat(64 * 1024 - 1);
	std::fs::write(&path, format!("\nfirst\n{long}\n{exact}\n\nlast")).expect("write");
	let file = std::fs::File::open(&path).expect("open");
	let mut reader = Backwards::new(file, None).expect("reader");
	let mut line = Vec::new();
	for expected in ["last", "", &exact, &long, "first", ""] {
		assert_eq!(
			reader.previous(&mut line, MAX_LINE_BYTES).expect("read"),
			Line::Read
		);
		assert_eq!(line, expected.as_bytes());
	}
	assert_eq!(
		reader.previous(&mut line, MAX_LINE_BYTES).expect("read"),
		Line::End
	);
	assert_eq!(reader.position(), 0);
}

/// A record whose line is padded with `pad` characters in `extra`.
fn padded(time: u64, recipient: &str, pad: usize) -> DeliveryRecord {
	let mut record = record(time, recipient);
	record.extra.insert("pad".into(), "x".repeat(pad));
	record
}

/// The bytes of the line `record` makes in the day file, without its line
/// ending, measured by writing it to a scratch log.
fn line_length(record: &DeliveryRecord) -> usize {
	let scratch = tempfile::tempdir().expect("tempdir");
	let log = DeliveryLog::open(scratch.path(), 30);
	log.append(record).expect("append");
	let line = std::fs::read(scratch.path().join("deliverylog/2023-11-14.jsonl")).expect("read");
	line.len() - 1
}

#[test]
fn a_missing_log_folder_gives_an_empty_last_page() {
	let dir = tempfile::tempdir().expect("tempdir");
	let log = DeliveryLog::open(dir.path(), 30);
	assert!(!dir.path().join("deliverylog").exists());
	let page = log
		.page(10, (None, None), None, ReadBound::PER_REQUEST, |_, _| true)
		.expect("page");
	assert!(page.records.is_empty(), "{:?}", names(&page.records));
	assert_eq!(page.next, None);
}

#[test]
fn a_line_of_exactly_max_line_bytes_is_read_and_one_more_byte_is_skipped() {
	let dir = tempfile::tempdir().expect("tempdir");
	let log = DeliveryLog::open(dir.path(), 30);
	let base = line_length(&padded(NOON + 1, "exact", 0));
	assert!(base < MAX_LINE_BYTES);
	log.append(&record(NOON, "a")).expect("append");
	log.append(&padded(NOON + 1, "exact", MAX_LINE_BYTES - base))
		.expect("append");
	log.append(&padded(NOON + 2, "overs", MAX_LINE_BYTES - base + 1))
		.expect("append");
	log.append(&record(NOON + 3, "c")).expect("append");
	assert_eq!(
		pages(&log, 10, ReadBound::PER_REQUEST),
		[vec!["c", "exact", "a"]]
	);
}

#[test]
fn a_line_cut_in_the_middle_is_given_once_by_a_fresh_first_page_and_never_by_an_older_cursor() {
	let dir = tempfile::tempdir().expect("tempdir");
	let log = DeliveryLog::open(dir.path(), 30);
	append(&log, &[(NOON, "a"), (NOON + 1, "x")]);
	let scratch = tempfile::tempdir().expect("tempdir");
	DeliveryLog::open(scratch.path(), 30)
		.append(&record(NOON + 2, "b"))
		.expect("append");
	let full = std::fs::read(scratch.path().join("deliverylog/2023-11-14.jsonl")).expect("read");
	let cut = full.len() / 2;
	let path = dir.path().join("deliverylog/2023-11-14.jsonl");
	let mut file = OpenOptions::new().append(true).open(&path).expect("open");
	file.write_all(&full[..cut]).expect("first half");

	let older = log
		.page(1, (None, None), None, ReadBound::PER_REQUEST, |_, _| true)
		.expect("page");
	assert_eq!(names(&older.records), ["x"]);
	let older_from = older.next.expect("a position to go on from");

	file.write_all(&full[cut..]).expect("second half");
	let fresh = log
		.page(10, (None, None), None, ReadBound::PER_REQUEST, |_, _| true)
		.expect("page");
	assert_eq!(names(&fresh.records), ["b", "x", "a"]);
	let again = log
		.page(
			10,
			(None, None),
			Some(&older_from),
			ReadBound::PER_REQUEST,
			|_, _| true,
		)
		.expect("page");
	assert_eq!(names(&again.records), ["a"]);
}

#[test]
fn an_end_past_the_file_starts_at_its_end() {
	let dir = tempfile::tempdir().expect("tempdir");
	let path = dir.path().join("lines");
	std::fs::write(&path, "first\nlast").expect("write");
	let file = std::fs::File::open(&path).expect("open");
	let mut reader = Backwards::new(file, Some(4096)).expect("reader");
	assert_eq!(reader.position(), 10);
	let mut line = Vec::new();
	assert_eq!(
		reader.previous(&mut line, MAX_LINE_BYTES).expect("read"),
		Line::Read
	);
	assert_eq!(line, b"last");
	assert_eq!(
		reader.previous(&mut line, MAX_LINE_BYTES).expect("read"),
		Line::Read
	);
	assert_eq!(line, b"first");
	assert_eq!(
		reader.previous(&mut line, MAX_LINE_BYTES).expect("read"),
		Line::End
	);
	assert_eq!(reader.position(), 0);
}
