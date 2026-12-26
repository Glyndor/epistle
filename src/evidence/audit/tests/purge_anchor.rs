//! The purge anchor is judged against the newest purge record. A statement
//! changed after its record, or an anchor that disagrees on the day the
//! record names, is a mismatch: it is never taken for a purge still under way.

use std::path::Path;

use crate::evidence::ack::{Operator, acknowledge_at};
use crate::evidence::anchor;
use crate::evidence::audit::tests::base::DAY;
use crate::evidence::audit::{Options, verify};
use crate::evidence::chain::Chain;
use crate::evidence::checkpoint::{files, seal_closed_days};
use crate::evidence::day::Day;
use crate::evidence::key::EvidenceKey;
use crate::evidence::record::{Position, hash_from_hex, sha256};
use crate::evidence::retention::{PURGES_DIR, Step, sweep, sweep_steps};
use crate::evidence::test_support::{accepted_for, at};
use crate::evidence::tsa::fake::FakeTsa;
use crate::evidence::tsa::request::{build, random_nonce};

const MISMATCH: &str = "the purge anchor does not match the last purge record";

/// Days DAY..DAY+3, kept two days each, sealed and stamped, then purged
/// through DAY+2 so the anchor sits there.
fn purged_through_day_two() -> (tempfile::TempDir, EvidenceKey, FakeTsa) {
	let dir = tempfile::tempdir().expect("tempdir");
	let key = EvidenceKey::load_or_create(dir.path()).expect("key");
	let mut tsa = FakeTsa::new(at(DAY + 30, 0));
	let chain = Chain::open(dir.path()).expect("chain");
	for offset in 0..4 {
		chain
			.append_at(at(DAY + offset, 1), accepted_for(offset as u32, 2))
			.expect("append");
	}
	stamp(dir.path(), &key, &mut tsa, at(DAY + 4, 0));
	let swept = sweep(dir.path(), &key, &[tsa.anchor], at(DAY + 5, 12)).expect("sweep");
	assert_eq!(swept.days, 3, "DAY, DAY+1 and DAY+2 go");
	(dir, key, tsa)
}

/// Two more days, then a second purge cut short right after its record:
/// the record is in the chain and the anchor is one purge behind.
fn cut_after_second_purge() -> (tempfile::TempDir, EvidenceKey, FakeTsa) {
	let (dir, key, mut tsa) = purged_through_day_two();
	let chain = Chain::open(dir.path()).expect("chain");
	for offset in 4..6 {
		chain
			.append_at(at(DAY + offset, 1), accepted_for(offset as u32, 2))
			.expect("append");
	}
	stamp(dir.path(), &key, &mut tsa, at(DAY + 8, 0));
	sweep_steps(dir.path(), &key, &[tsa.anchor], at(DAY + 8, 12), |step| {
		step == Step::Recorded
	})
	.expect_err("cut short after the purge record");
	(dir, key, tsa)
}

fn stamp(root: &Path, key: &EvidenceKey, tsa: &mut FakeTsa, now: u64) {
	tsa.gen_time = now + 60;
	seal_closed_days(root, key, true, now).expect("seal");
	for day in Chain::open(root).expect("chain").days().expect("days") {
		let paths = files(root, day);
		if paths.json.exists() && !paths.tsr.exists() {
			let json = std::fs::read(&paths.json).expect("json");
			let response = tsa.respond(&build(&sha256(&json), random_nonce()).der);
			std::fs::write(&paths.tsr, response).expect("tsr");
		}
	}
}

/// Every break the walk reports, acknowledging each one in turn so the next
/// shows. Acknowledgements are made at hours before `now`.
fn all_breaks(root: &Path, key: &EvidenceKey, tsa: &FakeTsa, now: u64) -> Vec<String> {
	let mut texts = Vec::new();
	for hour in 1..9 {
		let report = verify(
			root,
			&Options {
				from: None,
				to: None,
				anchors: vec![tsa.anchor],
				now,
			},
		)
		.expect("verify");
		let Some(found) = report.first_break else {
			break;
		};
		texts.push(found.to_string());
		acknowledge_at(
			root,
			key,
			&found,
			"restored from backup",
			&Operator::named("uid=0 host=mail"),
			at(DAY + 8, hour),
		)
		.expect("acknowledge");
	}
	texts
}

#[test]
fn a_statement_changed_after_its_record_is_a_mismatch_not_an_unfinished_purge() {
	let (dir, key, tsa) = cut_after_second_purge();
	let now = at(DAY + 8, 12);
	let clean = verify(
		dir.path(),
		&Options {
			from: None,
			to: None,
			anchors: vec![tsa.anchor],
			now,
		},
	)
	.expect("verify");
	assert_eq!(
		clean.first_break, None,
		"the cut purge is unfinished, not broken"
	);
	let statement = dir
		.path()
		.join(PURGES_DIR)
		.join(format!("{}.json", Day(DAY + 5).name()));
	let mut bytes = std::fs::read(&statement).expect("statement");
	let last = bytes.len() - 1;
	bytes[last] = bytes[last].wrapping_add(1);
	std::fs::write(&statement, bytes).expect("change one byte");
	let texts = all_breaks(dir.path(), &key, &tsa, now);
	assert!(
		texts.iter().any(|text| text.contains(MISMATCH)),
		"{texts:?}"
	);
}

#[test]
fn an_anchor_that_disagrees_on_the_same_day_is_a_mismatch() {
	let (dir, key, tsa) = purged_through_day_two();
	let now = at(DAY + 5, 13);
	let chain_dir = dir.path().join(crate::evidence::chain::CHAIN_DIR);
	let current = anchor::load(&chain_dir).expect("load").expect("anchor");
	let clean = verify(
		dir.path(),
		&Options {
			from: None,
			to: None,
			anchors: vec![tsa.anchor],
			now,
		},
	)
	.expect("verify");
	assert_eq!(clean.first_break, None);
	anchor::write(
		&chain_dir,
		&current.through,
		&Position {
			hash: sha256(b"another record"),
			seq: current.last_seq,
			time: current.last_time,
		},
		&hash_from_hex(&current.checkpoint).expect("checkpoint hash"),
	)
	.expect("rewrite anchor");
	let texts = all_breaks(dir.path(), &key, &tsa, now);
	assert!(
		texts.iter().any(|text| text.contains(MISMATCH)),
		"{texts:?}"
	);
}
