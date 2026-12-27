//! The stall window and the minimum rate of an answer's output, judged at
//! instants the test chooses. Every instant is built forward from a point
//! already some way into the clock, so no test subtracts a duration.

use std::time::Duration;

use tokio::time::Instant;

use super::{Pace, Pacer};
use crate::net::http_serve::{MIN_RESPONSE_RATE, RATE_FLOOR_AFTER, RATE_WINDOW};
use std::io;
use std::task::{Context, Poll, Waker};

fn secs(count: u64) -> Duration {
	Duration::from_secs(count)
}

#[test]
fn a_write_that_waits_the_whole_stall_window_is_cut_at_its_end() {
	let t0 = Instant::now() + secs(100);
	let mut pace = Pace::default();
	assert!(pace.blocked(t0).is_ok());
	assert!(pace.blocked(t0 + secs(29)).is_ok());
	assert!(
		pace.blocked(t0 + secs(30)).is_err(),
		"a write that waited the whole stall window was not cut"
	);
}

#[test]
fn an_accepted_octet_starts_the_stall_window_again() {
	let t0 = Instant::now() + secs(100);
	let mut pace = Pace::default();
	assert!(pace.blocked(t0).is_ok());
	pace.accepted(10, t0 + secs(20));
	assert!(pace.blocked(t0 + secs(25)).is_ok());
	assert!(pace.blocked(t0 + secs(54)).is_ok());
	assert!(
		pace.blocked(t0 + secs(55)).is_err(),
		"a write waiting from the octet on was not cut a window after it began"
	);
}

#[test]
fn an_answer_under_the_first_mebibyte_is_not_held_to_the_rate() {
	let t0 = Instant::now() + secs(100);
	let mut pace = Pace::default();
	pace.accepted(RATE_FLOOR_AFTER - 1000, t0);
	assert!(pace.blocked(t0).is_ok());
	pace.accepted(999, t0 + secs(20));
	assert!(pace.blocked(t0 + secs(20)).is_ok());
	assert!(
		pace.blocked(t0 + secs(30)).is_ok(),
		"an answer that has not sent a mebibyte was held to the rate"
	);
}

#[test]
fn past_the_first_mebibyte_a_window_with_too_few_octets_is_cut() {
	let t0 = Instant::now() + secs(100);
	let mut pace = Pace::default();
	pace.accepted(RATE_FLOOR_AFTER, t0);
	assert!(pace.blocked(t0).is_ok());
	pace.accepted(1000, t0 + secs(20));
	assert!(pace.blocked(t0 + secs(20)).is_ok());
	assert!(
		pace.blocked(t0 + secs(30)).is_err(),
		"a client below the minimum rate past the first mebibyte was not cut"
	);
}

#[test]
fn past_the_first_mebibyte_a_window_at_the_minimum_rate_is_kept() {
	let t0 = Instant::now() + secs(100);
	let mut pace = Pace::default();
	pace.accepted(RATE_FLOOR_AFTER, t0);
	assert!(pace.blocked(t0).is_ok());
	pace.accepted(MIN_RESPONSE_RATE * RATE_WINDOW.as_secs(), t0 + secs(29));
	assert!(pace.blocked(t0 + secs(29)).is_ok());
	assert!(
		pace.blocked(t0 + secs(30)).is_ok(),
		"a client at the minimum rate was cut"
	);
}

#[test]
fn a_wait_after_a_quiet_spell_counts_only_its_own_time() {
	let t0 = Instant::now() + secs(100);
	let mut pace = Pace::default();
	pace.accepted(RATE_FLOOR_AFTER, t0);
	assert!(pace.blocked(t0).is_ok());
	pace.accepted(64 * 1024, t0 + secs(1));
	// The server sends nothing from the second to the sixtieth second. The
	// write that waits from the sixtieth second on has one second of waiting
	// in its window so far, and only the quiet time would make it cut.
	assert!(
		pace.blocked(t0 + secs(60)).is_ok(),
		"the quiet time before a wait was counted as waiting"
	);
	assert!(
		pace.blocked(t0 + secs(88)).is_ok(),
		"a wait with 29 seconds in its window was cut"
	);
}

/// A new answer on a keep-alive connection is not held to the rate of the
/// one before it: its octets are counted from zero, so a slow reader of one
/// octet per window is kept, as it would be on a new connection.
#[test]
fn a_new_answer_is_counted_from_zero() {
	let t0 = Instant::now() + secs(100);
	let mut pacer = Pacer::default();
	pacer.pace.accepted(RATE_FLOOR_AFTER, t0);
	pacer.begin_answer();
	let mut now = t0;
	for _ in 0..3 {
		assert!(pacer.pace.blocked(now).is_ok());
		now += secs(29);
		pacer.pace.accepted(1, now);
	}
	assert!(
		pacer.pace.blocked(now).is_ok(),
		"the second answer was held to the rate of the first"
	);
}

/// A poll that finds the write still waiting arms the timer for the next
/// check; a poll after the stall window has run out is an error.
#[tokio::test(start_paused = true)]
async fn judge_arms_the_timer_and_cuts_the_write_after_the_stall() {
	let waker = Waker::noop();
	let mut cx = Context::from_waker(waker);
	let mut pacer = Pacer::default();
	assert!(pacer.judge(&mut cx, Poll::Pending).is_pending());
	tokio::time::advance(secs(10)).await;
	assert!(
		pacer.judge(&mut cx, Poll::Pending).is_pending(),
		"a write inside the stall window was cut"
	);
	tokio::time::advance(secs(21)).await;
	match pacer.judge(&mut cx, Poll::Pending) {
		Poll::Ready(Err(error)) => assert_eq!(error.kind(), io::ErrorKind::TimedOut),
		other => panic!("a write past the stall window was not cut: {other:?}"),
	}
}

/// A flush that finished with zero octets ends the wait, and the window that
/// follows starts afresh: a short wait after it is not cut.
#[test]
fn a_zero_octet_acceptance_ends_the_wait_and_starts_a_fresh_window() {
	let t0 = Instant::now() + secs(100);
	let mut pace = Pace::default();
	assert!(pace.blocked(t0).is_ok());
	pace.accepted(0, t0 + secs(25));
	assert!(pace.blocked(t0 + secs(35)).is_ok());
	assert!(
		pace.blocked(t0 + secs(60)).is_ok(),
		"a window after a zero-octet acceptance was cut below the rate"
	);
}
