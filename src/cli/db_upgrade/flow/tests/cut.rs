//! A move cut short leaves its record behind: the next run puts the old major
//! back from it and starts over, and the record is gone once the restored
//! database has passed its row counts or the old major is back.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;

use super::fake::{Fake, NEW, OLD};
use super::upgrade;

/// The calls of a move that succeeds, in order.
fn full_run() -> Vec<String> {
	let mut stack = Fake::new();
	upgrade(&mut stack, NEW).expect("upgrade");
	stack.calls
}

/// A move cut before its call number `index`, and the state it leaves.
fn cut_at(index: usize) -> Fake {
	let mut stack = Fake::new();
	stack.cut_at = Some(index);
	let cut = catch_unwind(AssertUnwindSafe(|| upgrade(&mut stack, NEW)));
	assert!(
		cut.is_err(),
		"the move was not cut before call {index}: {:?}",
		stack.calls
	);
	stack
}

/// The position of the first call named `call` in `calls`.
fn at(calls: &[String], call: &str) -> usize {
	calls
		.iter()
		.position(|name| name == call)
		.unwrap_or_else(|| panic!("{call} is not among {calls:?}"))
}

#[test]
fn a_move_cut_before_its_record_is_removed_is_put_back_by_the_next_run() {
	let calls = full_run();
	let written = at(&calls, "mark");
	let removed = at(&calls, "unmark");
	// The record is there from its first write until the call that removes it.
	for (index, call) in calls.iter().enumerate().take(removed + 1) {
		let mut stack = cut_at(index);
		upgrade(&mut stack, NEW)
			.unwrap_or_else(|error| panic!("the run after the cut before {}: {error}", call));
		let recorded = index > written;
		assert_eq!(
			stack.said("was cut short"),
			recorded,
			"cut before {}: {:?}",
			call,
			stack.logged
		);
		assert!(
			!stack.said("nothing to upgrade"),
			"cut before {}: {:?}",
			call,
			stack.logged
		);
		assert!(stack.compose.contains(NEW), "cut before {}", call);
		assert!(
			stack.record.is_none(),
			"cut before {}: the record is gone",
			call
		);
	}
}

/// A move cut after its record is removed leaves nothing to put back: the next
/// run finds the new major in the compose file and says so.
#[test]
fn a_move_cut_after_its_record_is_removed_leaves_nothing_to_put_back() {
	let calls = full_run();
	let removed = at(&calls, "unmark");
	for (index, call) in calls.iter().enumerate().skip(removed + 1) {
		let mut stack = cut_at(index);
		assert!(stack.record.is_none(), "cut before {}", call);
		upgrade(&mut stack, NEW)
			.unwrap_or_else(|error| panic!("the run after the cut before {}: {error}", call));
		assert!(
			stack.said("nothing to upgrade"),
			"cut before {}: {:?}",
			call,
			stack.logged
		);
		assert!(
			!stack.said("was cut short"),
			"cut before {}: {:?}",
			call,
			stack.logged
		);
		assert!(stack.compose.contains(NEW), "cut before {}", call);
	}
}

#[test]
fn a_move_cut_after_its_compose_is_written_is_not_taken_for_done() {
	let calls = full_run();
	let swapped = at(&calls, "podup up -d db");
	let mut stack = cut_at(swapped);
	assert_eq!(stack.compose, Fake::new().compose.replace(OLD, NEW));
	upgrade(&mut stack, NEW).expect("the next run moves the database");
	assert!(stack.said("was cut short"), "{:?}", stack.logged);
	assert!(
		stack.said(
			"the dump taken before the cut stays at /data/backups/pre-db-upgrade-18-to-19.sql.gz"
		),
		"the operator is told where the dump of the cut move is: {:?}",
		stack.logged
	);
	assert!(
		stack.calls.iter().any(|call| call == "write 18"),
		"the old compose is written back first: {:?}",
		stack.calls
	);
}

/// The record is written before mail stops, and removed before mail starts
/// again on the new major, once the restored database has passed its counts.
#[test]
fn the_record_is_written_before_mail_stops_and_gone_before_mail_starts_again() {
	let mut stack = Fake::new();
	upgrade(&mut stack, NEW).expect("upgrade");
	assert!(
		at(&stack.calls, "mark") < at(&stack.calls, "podup stop mail"),
		"{:?}",
		stack.calls
	);
	assert!(
		at(&stack.calls, "unmark") < at(&stack.calls, "podup up -d"),
		"{:?}",
		stack.calls
	);
	assert!(stack.record.is_none(), "{:?}", stack.calls);
}

#[test]
fn the_record_names_the_dump_once_it_is_taken() {
	let calls = full_run();
	let stopped_db = at(&calls, "podup stop db");
	let stack = cut_at(stopped_db);
	let record = stack.record.expect("the record is there");
	assert_eq!((record.from, record.to), (18, 19));
	assert_eq!(
		record.dump.as_deref(),
		Some(Path::new("/data/backups/pre-db-upgrade-18-to-19.sql.gz"))
	);
	assert_eq!(record.compose, Fake::new().compose);
}

#[test]
fn the_record_is_gone_once_a_failed_move_is_put_back() {
	let mut stack = Fake::new();
	stack.fail = Some("healthy db");
	upgrade(&mut stack, NEW).expect_err("the move fails");
	assert!(stack.record.is_none(), "{:?}", stack.calls);
	assert!(stack.compose.contains(OLD));
}

/// The record is gone once the restored database has passed its counts, before
/// mail starts, so a check that fails afterwards leaves no record behind.
#[test]
fn a_move_that_fails_its_checks_has_no_record_left() {
	let mut stack = Fake::new();
	stack.failing = vec![("db".to_string(), "the role has SUPERUSER".to_string())];
	let error = upgrade(&mut stack, NEW).expect_err("the checks fail");
	assert!(stack.record.is_none(), "{:?}", stack.calls);
	assert!(
		error.contains("The upgrade record is already removed"),
		"{error}"
	);
}

/// A stack that does not start again after the restored database has passed
/// its counts is reported as such, with the record already removed and the
/// old cluster kept.
#[test]
fn a_stack_that_does_not_start_after_the_counts_pass_has_no_record_left() {
	let mut stack = Fake::new();
	stack.fail = Some("podup up -d");
	let error = upgrade(&mut stack, NEW).expect_err("the stack does not start");
	assert!(stack.record.is_none(), "{:?}", stack.calls);
	assert!(error.contains("the upgrade record is removed"), "{error}");
	assert!(error.contains("did not start again"), "{error}");
	assert!(!stack.removed_anything(), "{:?}", stack.calls);
}

#[test]
fn a_record_that_cannot_be_read_stops_the_upgrade_before_anything_runs() {
	let mut stack = Fake::new();
	stack.unreadable = true;
	let error = upgrade(&mut stack, NEW).expect_err("the upgrade refuses");
	assert!(error.contains("cannot be read"), "{error}");
	assert!(stack.calls.is_empty(), "{:?}", stack.calls);
}

/// A cut move whose old major cannot be started again stops the next run
/// before anything is moved: the record stays, and no record is removed.
#[test]
fn a_cut_move_whose_old_major_cannot_start_keeps_the_record_and_moves_nothing() {
	let mut stack = cut_at(2);
	assert!(stack.record.is_some(), "the cut move left no record");
	stack.cut_at = None;
	stack.fail = Some("podup up -d");
	let error = upgrade(&mut stack, NEW).expect_err("the put-back fails");
	assert!(
		error.contains("cannot put PostgreSQL 18 back after the cut"),
		"{error}"
	);
	assert!(
		stack.record.is_some(),
		"the record was removed: {:?}",
		stack.calls
	);
	assert!(
		!stack.calls.iter().any(|call| call == "unmark"),
		"the record was removed: {:?}",
		stack.calls
	);
	assert!(
		!stack.calls.iter().any(|call| call == "podup stop mail"),
		"mail was stopped for a move that did not start: {:?}",
		stack.calls
	);
}
