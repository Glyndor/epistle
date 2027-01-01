//! What a calendar made on purpose, or a lost record, can make a scan keep and
//! do.

use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use super::super::bounds::{MAX_ALARMS, Queue, first_out_of_work};
use super::super::record::{load, state_path};
use super::super::scheduler::scan_all;
use super::super::{DAY, Moved, State, due, parse};
use super::{OWNER, account, at, deliver_into, keys, put, scan, sink};

/// One event of an object, with an email alarm at each of `triggers`.
fn vevent(uid: &str, start: &str, rule: &str, triggers: &[String]) -> String {
	let alarms: String = triggers
		.iter()
		.map(|trigger| format!("BEGIN:VALARM\r\nACTION:EMAIL\r\n{trigger}\r\nEND:VALARM\r\n"))
		.collect();
	format!("BEGIN:VEVENT\r\nUID:{uid}\r\nDTSTART:{start}\r\n{rule}{alarms}END:VEVENT\r\n")
}

fn object(events: impl Iterator<Item = String>) -> String {
	format!(
		"BEGIN:VCALENDAR\r\n{}END:VCALENDAR\r\n",
		events.collect::<String>()
	)
}

fn quarter_before() -> Vec<String> {
	vec!["TRIGGER:-PT15M".to_string()]
}

#[test]
fn alarms_too_late_at_the_first_look_are_neither_sent_nor_recorded() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "b_late");
	let triggers: Vec<String> = (0..MAX_ALARMS)
		.map(|minute| format!("TRIGGER:-PT{minute}M"))
		.collect();
	let events = (0..20_000 / MAX_ALARMS)
		.map(|n| vevent(&format!("late-{n}"), "20300101T060000Z", "", &triggers));
	put(&root, "late.ics", &object(events));
	let sent = sink();
	scan(&root, "b_late", "20300101T094500Z", &sent);
	assert!(sent.borrow().is_empty());
	assert!(!state_path(&root).exists(), "nothing to record");
}

#[test]
fn a_lost_record_keeps_one_time_and_no_key_for_each_alarm_due() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "b_lost");
	let due = (0..5_000).map(|n| {
		vevent(
			&format!("due-{n}"),
			"20300101T100000Z",
			"",
			&quarter_before(),
		)
	});
	put(&root, "due.ics", &object(due));
	let later = vevent("later", "20300101T120000Z", "", &quarter_before());
	put(&root, "later.ics", &object(std::iter::once(later)));
	fs::write(state_path(&root), "not json").expect("damaged record");
	let sent = sink();
	scan(&root, "b_lost", "20300101T095000Z", &sent);
	assert!(sent.borrow().is_empty());
	assert_eq!(keys(&root), 0);
	assert!(fs::metadata(state_path(&root)).expect("a record").len() < 4096);
	// After a restart, what fell due before the record was started stays unsent.
	scan(&root, "b_lost", "20300101T095100Z", &sent);
	assert!(sent.borrow().is_empty());
	scan(&root, "b_lost", "20300101T114500Z", &sent);
	assert_eq!(sent.borrow().len(), 1);
}

#[test]
fn a_record_lost_after_an_alarm_went_out_does_not_send_it_again() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "b_again");
	let one = vevent("one", "20300101T100000Z", "", &quarter_before());
	put(&root, "one.ics", &object(std::iter::once(one)));
	let sent = sink();
	scan(&root, "b_again", "20300101T095600Z", &sent);
	assert_eq!(sent.borrow().len(), 1);
	fs::write(state_path(&root), "not json").expect("damaged record");
	scan(&root, "b_again", "20300101T095700Z", &sent);
	assert_eq!(sent.borrow().len(), 1);
	let state = load(&state_path(&root)).expect("a new record");
	assert_eq!(state.since, Some(at("20300101T095700Z")));
}

#[test]
fn an_alarm_due_at_the_time_the_record_was_started_is_sent() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "b_since");
	let one = vevent("one", "20300101T100000Z", "", &quarter_before());
	put(&root, "one.ics", &object(std::iter::once(one)));
	fs::write(state_path(&root), "not json").expect("damaged record");
	let sent = sink();
	scan(&root, "b_since", "20300101T094500Z", &sent);
	assert_eq!(sent.borrow().len(), 1);
}

#[test]
fn a_record_written_before_it_kept_a_time_reads() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "b_old");
	let old = r#"{"holder":"h","sent":{"k":1},"until":{"k":2},"day":3,"count":4}"#;
	fs::write(state_path(&root), old).expect("record");
	let state = load(&state_path(&root)).expect("reads");
	assert_eq!(state.since, None);
	assert_eq!(state.sent.len(), 1);
}

#[test]
fn an_account_that_spends_its_steps_is_told_and_leaves_the_others_theirs() {
	let data = tempfile::tempdir().expect("tempdir");
	let spent = account(data.path(), "b_spent");
	// Each walks from 1600 until it has no step of its own left.
	let hard = (0..21).map(|n| {
		vevent(
			&format!("hard-{n}"),
			"16000101T100000Z",
			"RRULE:FREQ=MONTHLY;BYDAY=1TU;COUNT=9000\r\n",
			&quarter_before(),
		)
	});
	let after = [
		vevent("after", "20300101T100000Z", "", &quarter_before()),
		vevent(
			"after-daily",
			"20300101T100000Z",
			"RRULE:FREQ=DAILY\r\n",
			&quarter_before(),
		),
	];
	put(&spent, "hard.ics", &object(hard.chain(after)));
	let other = account(data.path(), "b_other");
	let plain = vevent("plain", "20300101T100000Z", "", &quarter_before());
	put(&other, "plain.ics", &object(std::iter::once(plain)));
	let sent = sink();
	let now = at("20300101T094500Z");
	scan_all(
		data.path(),
		now,
		&|_| true,
		&|_| Some(OWNER.to_string()),
		&deliver_into(&sent),
	);
	// The plain event after the spent series is sent, the daily one is not.
	assert_eq!(sent.borrow().len(), 2);
	assert_eq!(keys(&spent), 1);
	assert_eq!(keys(&other), 1);
	assert!(
		!first_out_of_work("b_spent", now.div_euclid(DAY)),
		"the warning was given"
	);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_between_the_events_of_one_object_ends_the_scan() {
	let events = (1..=10).map(|n| {
		vevent(
			&format!("stop-between-{n}"),
			"20300101T100000Z",
			"",
			&quarter_before(),
		)
	});
	let ics = object(events);
	let now = at("20300101T094500Z");
	let stop = Arc::new(AtomicBool::new(false));
	let mut paused = crate::pause::hold("alarms_event", "stop-between-3");
	let flag = stop.clone();
	let running = std::thread::spawn(move || {
		let floating = Arc::new(crate::webdav::tz::Zone::Utc);
		let parsed = parse(&[ics], &floating, now);
		let mut queue = Queue::default();
		due(
			&parsed,
			&State::default(),
			now,
			&Moved::new(),
			&mut { usize::MAX },
			&flag,
			&mut queue,
		);
		queue.send.len()
	});
	assert!(paused.reached().await, "the third event is being judged");
	stop.store(true, Ordering::Relaxed);
	drop(paused);
	assert_eq!(running.join().expect("thread"), 3);
}
