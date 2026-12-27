use super::*;
use crate::evidence::ack::{Operator, acknowledge_at};
use crate::evidence::chain::Chain;
use crate::evidence::key::verify as verify_signature;
use crate::evidence::record::MAX_LINE;
use crate::evidence::test_support::{accepted, accepted_for, at, delivered};
use crate::evidence::verify::Problem;

const DAY: i64 = 20_740;

fn two_days() -> (tempfile::TempDir, Vec<[u8; 32]>) {
	let dir = tempfile::tempdir().expect("tempdir");
	let chain = Chain::open(dir.path()).expect("open");
	let hashes = vec![
		chain
			.append_at(at(DAY, 1), accepted_for(1, 30))
			.expect("append"),
		chain.append_at(at(DAY, 2), delivered(1)).expect("append"),
		chain
			.append_at(at(DAY + 1, 3), accepted_for(2, 10))
			.expect("append"),
	];
	(dir, hashes)
}

#[test]
fn a_closed_day_is_sealed_with_its_root_hashes_and_signature() {
	let (dir, hashes) = two_days();
	let key = EvidenceKey::load_or_create(dir.path()).expect("key");
	let sealed = seal_closed_days(dir.path(), &key, true, at(DAY + 2, 0)).expect("seal");
	assert_eq!(sealed, vec![Day(DAY), Day(DAY + 1)]);
	let (first, first_bytes) = load(dir.path(), Day(DAY)).expect("load").expect("first");
	let mut tree = TreeBuilder::new();
	tree.push(leaf_hash(&hashes[0]));
	tree.push(leaf_hash(&hashes[1]));
	let (root, _) = tree.finish(&[]);
	assert_eq!(first.records, 2);
	assert_eq!(first.merkle_root, to_hex(&root));
	assert_eq!(first.first_prev, to_hex(&crate::evidence::record::GENESIS));
	assert_eq!(first.last_hash, to_hex(&hashes[1]));
	assert_eq!(first.prev_checkpoint, None);
	assert_eq!(first.retain_until, Day(DAY + 365).name());
	assert_eq!(first.timestamp, "enabled");
	assert_eq!(first.key, key.id());
	let signature = std::fs::read(files(dir.path(), Day(DAY)).sig).expect("sig");
	assert!(verify_signature(
		&key.public_key(),
		&first_bytes,
		&signature
	));
	let (second, _) = load(dir.path(), Day(DAY + 1))
		.expect("load")
		.expect("second");
	assert_eq!(second.first_prev, to_hex(&hashes[1]));
	assert_eq!(second.prev_checkpoint, Some(to_hex(&sha256(&first_bytes))));
	assert_eq!(second.retain_until, Day(DAY + 1 + 10).name());
}

#[test]
fn today_is_not_sealed_and_sealing_twice_changes_nothing() {
	let (dir, _) = two_days();
	let key = EvidenceKey::load_or_create(dir.path()).expect("key");
	let sealed = seal_closed_days(dir.path(), &key, false, at(DAY + 1, 12)).expect("seal");
	assert_eq!(sealed, vec![Day(DAY)]);
	let before = std::fs::read(files(dir.path(), Day(DAY)).json).expect("json");
	let again = seal_closed_days(dir.path(), &key, false, at(DAY + 9, 0)).expect("seal");
	assert_eq!(again, vec![Day(DAY + 1)]);
	let after = std::fs::read(files(dir.path(), Day(DAY)).json).expect("json");
	assert!(before == after, "an existing checkpoint was rewritten");
}

#[test]
fn a_broken_day_is_not_sealed() {
	let (dir, _) = two_days();
	let path = Chain::open(dir.path()).expect("open").day_file(Day(DAY));
	let text = std::fs::read_to_string(&path).expect("read");
	std::fs::write(&path, text.replace("Notice 1", "Notice X")).expect("tamper");
	let key = EvidenceKey::load_or_create(dir.path()).expect("key");
	match seal_closed_days(dir.path(), &key, true, at(DAY + 2, 0)) {
		Err(SealError::Broken(at)) => assert_eq!((at.day, at.line), (Day(DAY), 2)),
		other => panic!("sealed a broken day: {:?}", other.map(|days| days.len())),
	}
	assert!(!files(dir.path(), Day(DAY)).json.exists());
}

#[test]
fn a_day_that_does_not_follow_the_previous_checkpoint_is_not_sealed() {
	let (dir, _) = two_days();
	let key = EvidenceKey::load_or_create(dir.path()).expect("key");
	seal_closed_days(dir.path(), &key, true, at(DAY + 1, 12)).expect("seal first");
	// Rewrite the second day so it chains onto something else.
	let chain = Chain::open(dir.path()).expect("open");
	std::fs::remove_file(chain.day_file(Day(DAY + 1))).expect("remove");
	std::fs::remove_file(chain.day_file(Day(DAY))).expect("remove");
	chain
		.append_at(at(DAY + 1, 3), accepted(5))
		.expect("append");
	match seal_closed_days(dir.path(), &key, true, at(DAY + 2, 0)) {
		Err(SealError::Broken(at)) => assert_eq!((at.day, at.line), (Day(DAY + 1), 1)),
		other => panic!(
			"sealed a day off the chain: {:?}",
			other.map(|days| days.len())
		),
	}
}

#[test]
fn an_empty_day_file_is_passed_over_and_the_day_after_it_is_sealed() {
	let dir = tempfile::tempdir().expect("tempdir");
	let chain = Chain::open(dir.path()).expect("open");
	chain
		.append_at(at(DAY, 1), accepted_for(1, 30))
		.expect("append");
	// A day closed with nothing confirmed in it: its file is there, and empty.
	std::fs::write(chain.day_file(Day(DAY + 1)), b"").expect("empty day");
	chain
		.append_at(at(DAY + 2, 1), accepted_for(2, 30))
		.expect("append");
	let key = EvidenceKey::load_or_create(dir.path()).expect("key");
	let sealed = seal_closed_days(dir.path(), &key, true, at(DAY + 3, 0)).expect("seal");
	assert_eq!(sealed, vec![Day(DAY), Day(DAY + 2)]);
	assert!(load(dir.path(), Day(DAY + 1)).expect("load").is_none());
}

/// Closed days in the chain, each with two records, and today after them.
const CLOSED_DAYS: i64 = 4;

fn closed_days() -> tempfile::TempDir {
	closed_days_count(CLOSED_DAYS)
}

/// `count` closed days in the chain, each with two records.
fn closed_days_count(count: i64) -> tempfile::TempDir {
	let dir = tempfile::tempdir().expect("tempdir");
	let chain = Chain::open(dir.path()).expect("open");
	for offset in 0..count {
		let n = offset as u32 * 2 + 1;
		chain
			.append_at(at(DAY + offset, 1), accepted_for(n, 30))
			.expect("append");
		chain
			.append_at(at(DAY + offset, 2), delivered(n))
			.expect("append");
	}
	dir
}

/// Change the first record of closed day `offset`: the chain breaks at its
/// second line, the first one that does not follow the edited record.
fn edit_day(dir: &std::path::Path, offset: i64) {
	let n = offset as u32 * 2 + 1;
	let path = Chain::open(dir).expect("open").day_file(Day(DAY + offset));
	let text = std::fs::read_to_string(&path).expect("read");
	let edited = text.replacen(&format!("Notice {n}"), &format!("Notice {n} edited"), 1);
	assert_ne!(edited, text, "nothing to edit on day {offset}");
	std::fs::write(&path, edited).expect("tamper");
}

fn operator() -> Operator {
	Operator::named("uid=0 sudo_user=admin host=mail")
}

/// Break closed day `offset`, acknowledge the break, and seal: every closed
/// day is sealed, and each one carries on from the position the day before
/// reached, the break's day included.
fn seal_past_acknowledged_break(offset: i64) {
	let dir = closed_days();
	edit_day(dir.path(), offset);
	let key = EvidenceKey::load_or_create(dir.path()).expect("key");
	let break_at = match seal_closed_days(dir.path(), &key, true, at(DAY + CLOSED_DAYS, 0)) {
		Err(SealError::Broken(found)) => found,
		other => panic!("sealed a broken day: {:?}", other.map(|days| days.len())),
	};
	assert_eq!((break_at.day, break_at.line), (Day(DAY + offset), 2));
	acknowledge_at(
		dir.path(),
		&key,
		&break_at,
		"lost in a disk failure",
		&operator(),
		at(DAY + CLOSED_DAYS, 1),
	)
	.expect("acknowledge");
	let sealed = seal_closed_days(dir.path(), &key, true, at(DAY + CLOSED_DAYS, 2))
		.expect("seal past the acknowledged break");
	// The days before the break were sealed by the first attempt.
	let rest: Vec<Day> = (offset..CLOSED_DAYS).map(|day| Day(DAY + day)).collect();
	assert_eq!(sealed, rest);
	for day in 0..CLOSED_DAYS - 1 {
		let (before, _) = load(dir.path(), Day(DAY + day))
			.expect("load")
			.expect("sealed");
		let (after, _) = load(dir.path(), Day(DAY + day + 1))
			.expect("load")
			.expect("sealed");
		assert_eq!(after.first_prev, before.last_hash, "day {}", day + 1);
	}
	// The sealed days are judged as the audit judges them: the break is the
	// one acknowledged, and nothing else is.
	assert!(crate::evidence::ack::is_acknowledged(dir.path(), &break_at));
	let report = crate::evidence::audit::verify(
		dir.path(),
		&crate::evidence::audit::Options {
			from: None,
			to: None,
			anchors: Vec::new(),
			now: at(DAY + CLOSED_DAYS, 3),
		},
	)
	.expect("verify");
	assert_eq!(report.first_break, None, "{:?}", report.first_break);
	assert_eq!(report.acknowledged, vec![break_at]);
}

#[test]
fn an_acknowledged_break_in_the_first_closed_day_is_sealed_past() {
	seal_past_acknowledged_break(0);
}

#[test]
fn an_acknowledged_break_in_a_middle_closed_day_is_sealed_past() {
	seal_past_acknowledged_break(1);
}

#[test]
fn an_acknowledged_break_in_the_last_closed_day_is_sealed_past() {
	seal_past_acknowledged_break(CLOSED_DAYS - 1);
}

#[test]
fn an_unacknowledged_break_stops_the_sealing_at_its_day_in_any_position() {
	for offset in [0, 1, CLOSED_DAYS - 1] {
		let dir = closed_days();
		edit_day(dir.path(), offset);
		let key = EvidenceKey::load_or_create(dir.path()).expect("key");
		match seal_closed_days(dir.path(), &key, true, at(DAY + CLOSED_DAYS, 0)) {
			Err(SealError::Broken(found)) => assert_eq!(found.day, Day(DAY + offset)),
			other => panic!("sealed a broken day: {:?}", other.map(|days| days.len())),
		}
		for day in 0..CLOSED_DAYS {
			let sealed = files(dir.path(), Day(DAY + day)).json.exists();
			assert_eq!(sealed, day < offset, "day {day} with the break in {offset}");
		}
	}
}

#[test]
fn two_breaks_with_one_acknowledged_seal_up_to_the_other() {
	let dir = closed_days();
	edit_day(dir.path(), 0);
	edit_day(dir.path(), 2);
	let key = EvidenceKey::load_or_create(dir.path()).expect("key");
	let first = match seal_closed_days(dir.path(), &key, true, at(DAY + CLOSED_DAYS, 0)) {
		Err(SealError::Broken(found)) => found,
		other => panic!("sealed a broken day: {:?}", other.map(|days| days.len())),
	};
	acknowledge_at(
		dir.path(),
		&key,
		&first,
		"lost in a disk failure",
		&operator(),
		at(DAY + CLOSED_DAYS, 1),
	)
	.expect("acknowledge");
	match seal_closed_days(dir.path(), &key, true, at(DAY + CLOSED_DAYS, 2)) {
		Err(SealError::Broken(found)) => assert_eq!((found.day, found.line), (Day(DAY + 2), 2)),
		other => panic!(
			"sealed past the other break: {:?}",
			other.map(|days| days.len())
		),
	}
	for day in 0..CLOSED_DAYS {
		let sealed = files(dir.path(), Day(DAY + day)).json.exists();
		assert_eq!(sealed, day < 2, "day {day}");
	}
}

#[test]
fn the_sealing_after_a_restart_goes_on_from_the_days_already_sealed() {
	let dir = closed_days();
	edit_day(dir.path(), 1);
	let key = EvidenceKey::load_or_create(dir.path()).expect("key");
	let break_at = match seal_closed_days(dir.path(), &key, true, at(DAY + CLOSED_DAYS, 0)) {
		Err(SealError::Broken(found)) => found,
		other => panic!("sealed a broken day: {:?}", other.map(|days| days.len())),
	};
	assert!(files(dir.path(), Day(DAY)).json.exists());
	acknowledge_at(
		dir.path(),
		&key,
		&break_at,
		"lost in a disk failure",
		&operator(),
		at(DAY + CLOSED_DAYS, 1),
	)
	.expect("acknowledge");
	// The server starts again: the key and the chain are read from the disk.
	let key = EvidenceKey::load_or_create(dir.path()).expect("key after the restart");
	let sealed = seal_closed_days(dir.path(), &key, true, at(DAY + CLOSED_DAYS, 2))
		.expect("seal after the restart");
	assert_eq!(sealed, vec![Day(DAY + 1), Day(DAY + 2), Day(DAY + 3)]);
}

/// The break a sealing stopped at.
fn stopped_at(result: Result<Vec<Day>, SealError>) -> Break {
	match result {
		Err(SealError::Broken(found)) => found,
		other => panic!("sealed a broken day: {:?}", other.map(|days| days.len())),
	}
}

/// Seal the closed days of `dir` as at `now`, with timestamps.
fn seal(dir: &std::path::Path, key: &EvidenceKey, now: u64) -> Result<Vec<Day>, SealError> {
	seal_closed_days(dir, key, true, now)
}

/// Acknowledge `break_at` as of `now`, for the tests that seal past it.
fn acknowledge(dir: &std::path::Path, key: &EvidenceKey, break_at: &Break, now: u64) {
	acknowledge_at(
		dir,
		key,
		break_at,
		"lost in a disk failure",
		&operator(),
		now,
	)
	.expect("acknowledge");
}

/// The text of line `number` (1-based) of closed day `offset`.
fn line_of(dir: &std::path::Path, offset: i64, number: usize) -> String {
	let path = Chain::open(dir).expect("open").day_file(Day(DAY + offset));
	let text = std::fs::read_to_string(&path).expect("read");
	text.lines().nth(number - 1).expect("a line").to_string()
}

/// Write `replacement` in place of line `number` (1-based) of closed day
/// `offset`, keeping the newline that ended the line.
fn replace_line(dir: &std::path::Path, offset: i64, number: usize, replacement: &[u8]) {
	let path = Chain::open(dir).expect("open").day_file(Day(DAY + offset));
	let text = std::fs::read(&path).expect("read");
	let mut edited = Vec::new();
	for (index, line) in text.split_inclusive(|byte| *byte == b'\n').enumerate() {
		if index + 1 == number {
			edited.extend_from_slice(replacement);
			if line.ends_with(b"\n") {
				edited.push(b'\n');
			}
		} else {
			edited.extend_from_slice(line);
		}
	}
	std::fs::write(&path, edited).expect("tamper");
}

/// Cut the last line of closed day `offset` short: a write that never
/// completed, with no newline and only the first half of its record.
fn tear_last_line(dir: &std::path::Path, offset: i64) {
	let path = Chain::open(dir).expect("open").day_file(Day(DAY + offset));
	let text = std::fs::read(&path).expect("read");
	let body = &text[..text.len() - 1];
	let start = body
		.iter()
		.rposition(|byte| *byte == b'\n')
		.map_or(0, |newline| newline + 1);
	let cut = start + (body.len() - start) / 2;
	std::fs::write(&path, &text[..cut]).expect("tear");
}

/// Change line 1 of closed day 1 with `change`, which is given the line's
/// text, then acknowledge the break it causes and seal. The line is read past
/// and left out of the seal, so every closed day is sealed, and the audit
/// reports that break as acknowledged and nothing else.
fn seal_past_acknowledged_line(change: impl FnOnce(&str) -> Vec<u8>) {
	let dir = closed_days();
	let replacement = change(line_of(dir.path(), 1, 1).as_str());
	replace_line(dir.path(), 1, 1, &replacement);
	let key = EvidenceKey::load_or_create(dir.path()).expect("key");
	let broken = stopped_at(seal(dir.path(), &key, at(DAY + CLOSED_DAYS, 0)));
	assert_eq!((broken.day, broken.line), (Day(DAY + 1), 1));
	acknowledge(dir.path(), &key, &broken, at(DAY + CLOSED_DAYS, 1));
	let sealed = seal_closed_days(dir.path(), &key, true, at(DAY + CLOSED_DAYS, 2))
		.expect("seal past the acknowledged line");
	let rest: Vec<Day> = (1..CLOSED_DAYS).map(|day| Day(DAY + day)).collect();
	assert_eq!(sealed, rest);
	// Day 1 holds the record after the line, and day 2 carries on from it.
	let (second, _) = load(dir.path(), Day(DAY + 1))
		.expect("load")
		.expect("sealed");
	assert_eq!(second.records, 1);
	for day in 1..CLOSED_DAYS - 1 {
		let (before, _) = load(dir.path(), Day(DAY + day))
			.expect("load")
			.expect("sealed");
		let (after, _) = load(dir.path(), Day(DAY + day + 1))
			.expect("load")
			.expect("sealed");
		assert_eq!(after.first_prev, before.last_hash, "day {}", day + 1);
	}
	let report = audit_of(dir.path());
	assert_eq!(report.first_break, None, "{:?}", report.first_break);
	assert_eq!(report.acknowledged, vec![broken]);
}

#[test]
fn an_acknowledged_line_that_is_not_canonical_is_sealed_past() {
	seal_past_acknowledged_line(|line| line.replacen("\":", "\": ", 1).into_bytes());
}

#[test]
fn an_acknowledged_too_long_line_is_sealed_past() {
	seal_past_acknowledged_line(|_| vec![b'x'; MAX_LINE + 1]);
}

#[test]
fn an_acknowledged_torn_line_is_sealed_past() {
	let dir = closed_days();
	// The torn line ends day 1, so the first record of day 2 does not follow
	// the record before it: the two breaks are acknowledged one after the other.
	tear_last_line(dir.path(), 1);
	let key = EvidenceKey::load_or_create(dir.path()).expect("key");
	let torn = stopped_at(seal(dir.path(), &key, at(DAY + CLOSED_DAYS, 0)));
	assert_eq!((torn.day, torn.line), (Day(DAY + 1), 2));
	assert_eq!(torn.problem, Problem::Torn);
	acknowledge(dir.path(), &key, &torn, at(DAY + CLOSED_DAYS, 1));
	let link = stopped_at(seal(dir.path(), &key, at(DAY + CLOSED_DAYS, 2)));
	assert_eq!((link.day, link.line), (Day(DAY + 2), 1));
	acknowledge(dir.path(), &key, &link, at(DAY + CLOSED_DAYS, 3));
	let sealed = seal(dir.path(), &key, at(DAY + CLOSED_DAYS, 4))
		.expect("seal past both acknowledged breaks");
	assert_eq!(sealed, vec![Day(DAY + 2), Day(DAY + 3)]);
	let (second, _) = load(dir.path(), Day(DAY + 1))
		.expect("load")
		.expect("sealed");
	assert_eq!(second.records, 1);
	let report = audit_of(dir.path());
	assert_eq!(report.first_break, None, "{:?}", report.first_break);
	assert_eq!(report.acknowledged, vec![torn, link]);
}

#[test]
fn the_audit_and_the_sealing_stop_and_skip_at_the_same_places() {
	// Five closed days: clean, an acknowledged record, an acknowledged torn
	// line, a break nobody acknowledges, and a clean day after it.
	let dir = closed_days_count(5);
	edit_day(dir.path(), 1);
	tear_last_line(dir.path(), 2);
	let key = EvidenceKey::load_or_create(dir.path()).expect("key");
	let today = |hour| at(DAY + 5, hour);
	let record = stopped_at(seal(dir.path(), &key, today(0)));
	assert_eq!((record.day, record.line), (Day(DAY + 1), 2));
	acknowledge(dir.path(), &key, &record, today(1));
	let torn = stopped_at(seal(dir.path(), &key, today(2)));
	assert_eq!((torn.day, torn.line), (Day(DAY + 2), 2));
	acknowledge(dir.path(), &key, &torn, today(3));
	let stop = stopped_at(seal(dir.path(), &key, today(4)));
	assert_eq!((stop.day, stop.line), (Day(DAY + 3), 1));
	for offset in 0..5 {
		let sealed = files(dir.path(), Day(DAY + offset)).json.exists();
		assert_eq!(sealed, offset < 3, "day {offset}");
	}
	let report = crate::evidence::audit::verify(
		dir.path(),
		&crate::evidence::audit::Options {
			from: None,
			to: None,
			anchors: Vec::new(),
			now: today(5),
		},
	)
	.expect("verify");
	assert_eq!(report.first_break, Some(stop));
	assert_eq!(report.acknowledged, vec![record, torn]);
}

/// The audit of `dir` as at the end of the closed days.
fn audit_of(dir: &std::path::Path) -> crate::evidence::audit::Report {
	crate::evidence::audit::verify(
		dir,
		&crate::evidence::audit::Options {
			from: None,
			to: None,
			anchors: Vec::new(),
			now: at(DAY + CLOSED_DAYS, 3),
		},
	)
	.expect("verify")
}

#[test]
fn an_acknowledgement_taken_before_the_seal_covers_the_break_once_the_files_change() {
	let dir = closed_days();
	edit_day(dir.path(), 0);
	let key = EvidenceKey::load_or_create(dir.path()).expect("key");
	let break_at = stopped_at(seal(dir.path(), &key, at(DAY + CLOSED_DAYS, 0)));
	// The operator accepts the break while the day has no checkpoint yet.
	acknowledge(dir.path(), &key, &break_at, at(DAY + CLOSED_DAYS, 1));
	seal_closed_days(dir.path(), &key, true, at(DAY + CLOSED_DAYS, 2)).expect("seal");
	// The checkpoint is changed after the seal. The lines are the same, so the
	// break stays covered, and the checkpoint is judged on its own.
	let paths = files(dir.path(), Day(DAY));
	let mut json = std::fs::read(&paths.json).expect("json");
	json.push(b' ');
	std::fs::write(&paths.json, json).expect("write");
	let report = audit_of(dir.path());
	assert_eq!(report.acknowledged, vec![break_at.clone()]);
	let judged = report
		.first_break
		.expect("the changed checkpoint is judged");
	assert_eq!((judged.day, judged.line), (Day(DAY), 0), "{judged}");
	// The files are then deleted: the break stays covered, and the day is
	// judged as never sealed.
	for path in [&paths.json, &paths.sig, &paths.tsr] {
		if path.exists() {
			std::fs::remove_file(path).expect("remove");
		}
	}
	let report = audit_of(dir.path());
	assert_eq!(report.acknowledged, vec![break_at]);
	let judged = report
		.first_break
		.expect("the missing checkpoint is judged");
	assert_eq!((judged.day, judged.line), (Day(DAY), 0), "{judged}");
	assert!(judged.to_string().contains("missing"), "{judged}");
}
