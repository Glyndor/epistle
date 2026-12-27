//! A purge that is cut short is finished, once, from any step.

use super::base::{DAY, stamp_all, verified, with_empty_day};
use super::*;
use crate::evidence::test_support::{accepted_for, at};
use crate::evidence::tsa::fake::FakeTsa;

/// Four days kept two, sealed and stamped, and the time the first three can go.
pub(super) fn old_days() -> (tempfile::TempDir, EvidenceKey, FakeTsa, u64) {
	let dir = tempfile::tempdir().expect("tempdir");
	let key = EvidenceKey::load_or_create(dir.path()).expect("key");
	let mut tsa = FakeTsa::new(at(DAY + 30, 0));
	let chain = Chain::open(dir.path()).expect("chain");
	for offset in 0..4 {
		chain
			.append_at(at(DAY + offset, 1), accepted_for(offset as u32, 2))
			.expect("append");
	}
	stamp_all(dir.path(), &key, &mut tsa, at(DAY + 4, 0));
	(dir, key, tsa, at(DAY + 5, 12))
}

pub(super) fn purge_records(root: &Path) -> usize {
	let mut found = std::collections::HashSet::new();
	for day in Chain::open(root).expect("chain").days().expect("days") {
		crate::evidence::ack::walk_day_acknowledged(root, day, |line, record, _| {
			if matches!(record.entry, Entry::Purge(_)) {
				found.insert((day, line));
			}
		})
		.expect("walk");
	}
	found.len()
}

#[test]
fn a_purge_cut_short_at_any_step_is_finished_once_and_the_chain_verifies() {
	for cut_at in [
		Step::Verified,
		Step::Statement,
		Step::Recorded,
		Step::Anchored,
	] {
		let (dir, key, mut tsa, now) = old_days();
		sweep_steps(dir.path(), &key, &[tsa.anchor], now, |step| step == cut_at)
			.expect_err("cut short");
		let swept = sweep(dir.path(), &key, &[tsa.anchor], now + 300).expect("the next sweep");
		assert!(
			swept.refused.is_none(),
			"{cut_at:?}: the next sweep refused"
		);
		// Whatever the cut, the days went, once, with one statement.
		let chain = Chain::open(dir.path()).expect("chain");
		assert!(
			chain
				.days()
				.expect("days")
				.iter()
				.all(|day| *day >= Day(DAY + 3)),
			"{cut_at:?}: purged days are still there"
		);
		let later = at(DAY + 7, 0);
		chain
			.append_at(at(DAY + 6, 1), accepted_for(9, 2))
			.expect("append after");
		stamp_all(dir.path(), &key, &mut tsa, later);
		let report = verified(dir.path(), &tsa, later);
		assert_eq!(
			report.first_break.as_ref().map(ToString::to_string),
			None,
			"{cut_at:?}"
		);
		let statements = std::fs::read_dir(dir.path().join(PURGES_DIR))
			.expect("dir")
			.count();
		assert_eq!(statements, 2, "{cut_at:?}: one statement and its signature");
		assert_eq!(purge_records(dir.path()), 1, "{cut_at:?}");
	}
}

#[test]
fn a_second_purge_recorded_but_not_anchored_is_finished_by_the_next_sweep() {
	let (dir, key, mut tsa, now) = old_days();
	sweep(dir.path(), &key, &[tsa.anchor], now).expect("the first purge");
	let chain = Chain::open(dir.path()).expect("chain");
	for offset in 4..6 {
		chain
			.append_at(at(DAY + offset, 1), accepted_for(offset as u32, 2))
			.expect("append");
	}
	stamp_all(dir.path(), &key, &mut tsa, at(DAY + 8, 0));
	let later = at(DAY + 8, 12);
	sweep_steps(dir.path(), &key, &[tsa.anchor], later, |step| {
		step == Step::Recorded
	})
	.expect_err("cut short after the purge record");
	// The record is in the chain and the anchor is one purge behind: that is
	// an unfinished purge, not a break.
	let swept = sweep(dir.path(), &key, &[tsa.anchor], later + 300).expect("the next sweep");
	assert_eq!(swept.refused, None);
	assert_eq!(verified(dir.path(), &tsa, later + 600).first_break, None);
	assert!(
		chain
			.days()
			.expect("days")
			.iter()
			.all(|day| *day >= Day(DAY + 5)),
		"a purged day is still there"
	);
}

#[test]
fn a_statement_the_chain_never_named_is_dropped_and_the_purge_decided_again() {
	let (dir, key, tsa, now) = old_days();
	sweep_steps(dir.path(), &key, &[tsa.anchor], now, |step| {
		step == Step::Statement
	})
	.expect_err("cut short");
	assert_eq!(purge_records(dir.path()), 0, "nothing was recorded");
	let swept = sweep(dir.path(), &key, &[tsa.anchor], now + 300).expect("the next sweep");
	assert_eq!(swept.days, 3, "the days are purged by a fresh decision");
	assert_eq!(purge_records(dir.path()), 1);
}

#[test]
fn a_day_that_cannot_be_read_while_resuming_keeps_the_statement() {
	let (dir, key, tsa, now) = old_days();
	sweep_steps(dir.path(), &key, &[tsa.anchor], now, |step| {
		step == Step::Statement
	})
	.expect_err("cut short");
	let statement = dir
		.path()
		.join(PURGES_DIR)
		.join(format!("{}.json", Day(DAY + 2).name()));
	let signed = std::fs::read(&statement).expect("statement");
	// A day of the chain becomes unreadable (a transient failure, a fault).
	let day_file = Chain::open(dir.path())
		.expect("chain")
		.day_file(Day(DAY + 3));
	let kept = std::fs::read(&day_file).expect("day");
	std::fs::remove_file(&day_file).expect("remove");
	std::fs::create_dir(&day_file).expect("unreadable");
	sweep(dir.path(), &key, &[tsa.anchor], now + 300).expect_err("it cannot be told");
	assert_eq!(
		std::fs::read(&statement).expect("still there"),
		signed,
		"the signed statement was destroyed on a read that failed"
	);
	assert!(
		dir.path()
			.join(PURGES_DIR)
			.join(format!("{}.sig", Day(DAY + 2).name()))
			.exists()
	);
	// The day can be read again: the sweep goes on from the same statement.
	std::fs::remove_dir(&day_file).expect("unblock");
	std::fs::write(&day_file, kept).expect("restore");
	sweep(dir.path(), &key, &[tsa.anchor], now + 600).expect("the next sweep");
}

#[test]
fn an_empty_day_in_a_purge_run_is_removed_once_whatever_the_cut() {
	for cut_at in [
		Step::Verified,
		Step::Statement,
		Step::Recorded,
		Step::Anchored,
	] {
		let (dir, key, mut tsa) = with_empty_day();
		let now = at(DAY + 5, 12);
		sweep_steps(dir.path(), &key, &[tsa.anchor], now, |step| step == cut_at)
			.expect_err("cut short");
		let swept = sweep(dir.path(), &key, &[tsa.anchor], now + 300).expect("the next sweep");
		assert!(
			swept.refused.is_none(),
			"{cut_at:?}: the next sweep refused"
		);
		let chain = Chain::open(dir.path()).expect("chain");
		assert!(
			!chain.day_file(Day(DAY + 1)).exists(),
			"{cut_at:?}: the empty day is still there"
		);
		assert!(
			chain
				.days()
				.expect("days")
				.iter()
				.all(|day| *day >= Day(DAY + 3)),
			"{cut_at:?}: purged days are still there"
		);
		let later = at(DAY + 7, 0);
		chain
			.append_at(at(DAY + 6, 1), accepted_for(9, 2))
			.expect("append after");
		stamp_all(dir.path(), &key, &mut tsa, later);
		let report = verified(dir.path(), &tsa, later);
		assert_eq!(
			report.first_break.as_ref().map(ToString::to_string),
			None,
			"{cut_at:?}"
		);
		assert_eq!(purge_records(dir.path()), 1, "{cut_at:?}");
	}
}
