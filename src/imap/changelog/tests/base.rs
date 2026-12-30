use super::*;

fn root() -> tempfile::TempDir {
	tempfile::tempdir().expect("tempdir")
}

fn email(op: Op) -> Change {
	Change::email(op, uuid::Uuid::now_v7())
}

#[test]
fn every_change_gets_the_next_position() {
	let dir = root();
	let start = current(dir.path()).expect("current");
	assert_eq!(start.current, 0);
	let end = record(dir.path(), &[email(Op::Created), email(Op::Updated)]).expect("record");
	assert_eq!(end, 2);
	let (position, entries) = since(dir.path(), start.epoch, 0).expect("since");
	assert_eq!(position.current, 2);
	assert_eq!(position.epoch, start.epoch, "the epoch is stable");
	let positions: Vec<u64> = entries.iter().map(|e| e.position).collect();
	assert_eq!(positions, vec![1, 2]);
	assert_eq!(current(dir.path()).expect("current").current, 2);
}

#[test]
fn mailbox_ids_keep_spaces_and_normalise_inbox() {
	let dir = root();
	let epoch = current(dir.path()).expect("current").epoch;
	record(
		dir.path(),
		&[
			Change::mailbox(Op::Created, "Old Receipts"),
			Change::mailbox(Op::Updated, "inbox"),
		],
	)
	.expect("record");
	let (_, entries) = since(dir.path(), epoch, 0).expect("since");
	let ids: Vec<&str> = entries.iter().map(|e| e.change.id.as_str()).collect();
	assert_eq!(ids, vec!["Old Receipts", "INBOX"]);
}

/// Writers in parallel (IMAP sessions, SMTP delivery, JMAP) never reuse a
/// position: no increment is lost and every line is readable.
#[test]
fn concurrent_writers_never_share_a_position() {
	let dir = root();
	let epoch = current(dir.path()).expect("current").epoch;
	let threads: Vec<_> = (0..8)
		.map(|_| {
			let path = dir.path().to_path_buf();
			std::thread::spawn(move || {
				for _ in 0..50 {
					record(&path, &[email(Op::Updated)]).expect("record");
				}
			})
		})
		.collect();
	for thread in threads {
		thread.join().expect("join");
	}
	let (position, entries) = since(dir.path(), epoch, 0).expect("since");
	let positions: Vec<u64> = entries.iter().map(|e| e.position).collect();
	assert_eq!(
		positions,
		(1..=400).collect::<Vec<u64>>(),
		"400 records must hold positions 1..=400, each once"
	);
	assert_eq!(position.current, 400);
}

#[test]
fn since_refuses_other_epochs_and_future_positions() {
	let dir = root();
	let epoch = current(dir.path()).expect("current").epoch;
	record(dir.path(), &[email(Op::Created)]).expect("record");
	assert!(matches!(
		since(dir.path(), uuid::Uuid::now_v7(), 0),
		Err(SinceError::Unknown)
	));
	assert!(matches!(
		since(dir.path(), epoch, 2),
		Err(SinceError::Unknown)
	));
	assert!(since(dir.path(), epoch, 1).expect("current").1.is_empty());
}

#[test]
fn a_trimmed_journal_refuses_positions_below_its_floor() {
	let dir = root();
	let epoch = current(dir.path()).expect("current").epoch;
	for _ in 0..10 {
		record_with_limit(dir.path(), &[email(Op::Created)], 200).expect("record");
	}
	let position = current(dir.path()).expect("current");
	assert_eq!(position.current, 10, "trimming keeps the position");
	assert!(position.floor > 0, "the trim raised the floor");
	assert!(matches!(
		since(dir.path(), epoch, position.floor - 1),
		Err(SinceError::Unknown)
	));
	let (_, entries) = since(dir.path(), epoch, position.floor).expect("at the floor");
	assert_eq!(
		entries.first().map(|e| e.position),
		Some(position.floor + 1),
		"every line above the floor is kept"
	);
}

/// A crash mid-append leaves an unterminated line; it is never read and the
/// next record does not glue onto it.
#[test]
fn an_unterminated_line_is_ignored_and_repaired() {
	let dir = root();
	let epoch = current(dir.path()).expect("current").epoch;
	record(dir.path(), &[email(Op::Created)]).expect("record");
	let journal = dir.path().join(".jmap_changes");
	let mut file = std::fs::OpenOptions::new()
		.append(true)
		.open(&journal)
		.expect("open");
	file.write_all(b"2 E C 0189").expect("partial");
	drop(file);
	let (position, entries) = since(dir.path(), epoch, 0).expect("since");
	assert_eq!(position.current, 1, "the partial line is not committed");
	assert_eq!(entries.len(), 1);
	let id = uuid::Uuid::now_v7();
	record(dir.path(), &[Change::email(Op::Updated, id)]).expect("record");
	let (_, entries) = since(dir.path(), epoch, 1).expect("since");
	assert_eq!(
		entries,
		vec![Entry {
			position: 2,
			change: Change::email(Op::Updated, id)
		}]
	);
}

/// A lost header means positions can no longer be trusted: a new epoch
/// starts and every old state is refused.
#[test]
fn a_lost_header_starts_a_new_epoch() {
	let dir = root();
	let epoch = current(dir.path()).expect("current").epoch;
	record(dir.path(), &[email(Op::Created)]).expect("record");
	std::fs::remove_file(dir.path().join(".jmap_state")).expect("remove header");
	let fresh = current(dir.path()).expect("current");
	assert_ne!(fresh.epoch, epoch);
	assert_eq!(fresh.current, 0);
	assert!(matches!(
		since(dir.path(), epoch, 1),
		Err(SinceError::Unknown)
	));
}

/// Every journal starts a new generation, named by a UUID v7.
#[test]
fn a_new_journal_has_a_v7_epoch_and_keeps_it() {
	let dir = root();
	let first = current(dir.path()).expect("current");
	assert_eq!(first.epoch.get_version_num(), 7);
	record(dir.path(), &[email(Op::Created)]).expect("record");
	assert_eq!(current(dir.path()).expect("current").epoch, first.epoch);
	let other = root();
	assert_ne!(
		current(other.path()).expect("current").epoch,
		first.epoch,
		"two journals never share a generation"
	);
}

/// A header written when the epoch was a 64-bit number keeps working: the
/// journal and the states clients hold are not discarded, and a trim that
/// rewrites the header keeps the same epoch.
#[test]
fn a_header_with_a_numeric_epoch_is_read_and_kept() {
	let dir = root();
	std::fs::write(dir.path().join(".jmap_state"), "777 0\n").expect("header");
	let epoch = current(dir.path()).expect("current").epoch;
	assert_eq!(epoch, legacy_epoch(777));
	for _ in 0..10 {
		record_with_limit(dir.path(), &[email(Op::Created)], 200).expect("record");
	}
	let position = current(dir.path()).expect("current");
	assert!(position.floor > 0, "the trim rewrote the header");
	assert_eq!(position.epoch, epoch);
	let (_, entries) = since(dir.path(), legacy_epoch(777), position.floor).expect("since");
	assert!(!entries.is_empty());
	let text = std::fs::read_to_string(dir.path().join(".jmap_state")).expect("header");
	assert!(
		text.starts_with("00000000-0000-0000-0000-000000000309 "),
		"{text}"
	);
}

/// A header that is neither a number nor a UUID is a lost one.
#[test]
fn an_unreadable_epoch_starts_a_new_one() {
	let dir = root();
	std::fs::write(dir.path().join(".jmap_state"), "not-an-epoch 0\n").expect("header");
	let fresh = current(dir.path()).expect("current");
	assert_eq!(fresh.epoch.get_version_num(), 7);
}

#[test]
fn a_busy_journal_lock_is_an_error_not_an_empty_journal() {
	let dir = root();
	let start = current(dir.path()).expect("current");
	record(dir.path(), &[email(Op::Created)]).expect("record");
	let _held = super::super::lock(dir.path(), true).expect("holder");

	let error = current(dir.path()).expect_err("busy lock");

	assert!(crate::storage::lock::is_busy(&error), "{error}");
	assert!(matches!(
		since(dir.path(), start.epoch, 0),
		Err(SinceError::Io(_))
	));
}

#[test]
fn a_change_the_busy_journal_did_not_take_makes_the_client_resync() {
	let dir = root();
	let epoch = current(dir.path()).expect("current").epoch;
	{
		let _held = super::super::lock(dir.path(), true).expect("lock");
		note(dir.path(), &[email(Op::Created)]);
	}

	assert!(matches!(
		since(dir.path(), epoch, 0),
		Err(SinceError::Unknown)
	));
	let fresh = current(dir.path()).expect("current").epoch;
	assert_ne!(fresh, epoch);
	assert_eq!(current(dir.path()).expect("current").epoch, fresh);
}
