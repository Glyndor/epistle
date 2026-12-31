//! Alarms due after the start of their occurrence: how late one may still go.

use super::{account, event, keys, put, scan, sink};

#[test]
fn an_all_day_alarm_of_the_morning_is_sent_once() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_late_all_day");
	let ics = event("all-day", "20300101T000000Z", None, "TRIGGER:PT9H")
		.replace("DTSTART:20300101T000000Z", "DTSTART;VALUE=DATE:20300101");
	put(&root, "all-day.ics", &ics);
	let sent = sink();
	scan(&root, "a_late_all_day", "20300101T085900Z", true, &sent);
	assert_eq!(sent.borrow().len(), 0);
	scan(&root, "a_late_all_day", "20300101T090000Z", false, &sent);
	assert_eq!(sent.borrow().len(), 1);
	// A restart reads the state from disk again.
	scan(&root, "a_late_all_day", "20300101T093000Z", true, &sent);
	assert_eq!(sent.borrow().len(), 1);
	assert_eq!(keys(&root), 1);
}

#[test]
fn an_alarm_at_the_end_of_a_long_event_is_sent_once() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_late_end");
	let ics = event("long", "20300101T100000Z", None, "TRIGGER;RELATED=END:PT0S")
		.replace("SUMMARY:", "DTEND:20300101T130000Z\r\nSUMMARY:");
	put(&root, "long.ics", &ics);
	let sent = sink();
	scan(&root, "a_late_end", "20300101T125900Z", true, &sent);
	assert_eq!(sent.borrow().len(), 0);
	scan(&root, "a_late_end", "20300101T130000Z", false, &sent);
	assert_eq!(sent.borrow().len(), 1);
	scan(&root, "a_late_end", "20300101T133000Z", true, &sent);
	assert_eq!(sent.borrow().len(), 1);
	assert_eq!(keys(&root), 1);
}

#[test]
fn an_alarm_days_after_each_occurrence_is_sent() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_late_days");
	let ics = event(
		"after",
		"20300101T100000Z",
		Some("FREQ=DAILY;COUNT=3"),
		"TRIGGER:PT48H",
	);
	put(&root, "after.ics", &ics);
	let sent = sink();
	scan(&root, "a_late_days", "20300103T100000Z", true, &sent);
	assert_eq!(sent.borrow().len(), 1);
	scan(&root, "a_late_days", "20300104T100000Z", false, &sent);
	assert_eq!(sent.borrow().len(), 2);
}

#[test]
fn an_alarm_after_the_start_that_is_really_late_is_not_sent() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_late_missed");
	let ics = event("missed", "20300101T000000Z", None, "TRIGGER:PT9H");
	put(&root, "missed.ics", &ics);
	let sent = sink();
	scan(&root, "a_late_missed", "20300101T100100Z", true, &sent);
	assert_eq!(sent.borrow().len(), 0);
	assert_eq!(keys(&root), 1);
	scan(&root, "a_late_missed", "20300101T100200Z", false, &sent);
	assert_eq!(sent.borrow().len(), 0);
}

/// The hour is counted from the instant the alarm is due: at its last second it
/// is sent, once.
#[test]
fn an_alarm_an_hour_late_is_sent_once() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_late_edge");
	let ics = event("edge", "20300101T120000Z", None, "TRIGGER:-PT3H");
	put(&root, "edge.ics", &ics);
	let sent = sink();
	scan(&root, "a_late_edge", "20300101T100000Z", true, &sent);
	scan(&root, "a_late_edge", "20300101T100000Z", false, &sent);
	assert_eq!(sent.borrow().len(), 1);
}

/// One second more and it is not sent, though its occurrence has not started.
#[test]
fn an_alarm_over_an_hour_late_is_not_sent_before_the_start() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_late_over");
	let ics = event("over", "20300101T120000Z", None, "TRIGGER:-PT3H");
	put(&root, "over.ics", &ics);
	let sent = sink();
	scan(&root, "a_late_over", "20300101T100001Z", false, &sent);
	assert!(sent.borrow().is_empty());
}
