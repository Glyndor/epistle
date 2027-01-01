//! Alarms of recurring events: cancelled overrides and zoned exclusions. Each
//! test uses its own account name, as the parent module does.

use std::fs;

use super::super::record::state_path;
use super::super::scheduler::scan_account;
use super::{OWNER, account, at, deliver_into, event, keys, put, scan, sink};

#[test]
fn a_cancelled_override_silences_only_its_own_occurrence() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_override");
	let ics = concat!(
		"BEGIN:VCALENDAR\r\nVERSION:2.0\r\n",
		"BEGIN:VEVENT\r\nUID:cancelled-day\r\nDTSTAMP:20300101T000000Z\r\n",
		"DTSTART:20300101T100000Z\r\nSUMMARY:Standup\r\n",
		"ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:bob@example.org\r\n",
		"RRULE:FREQ=DAILY;COUNT=3\r\n",
		"BEGIN:VALARM\r\nACTION:EMAIL\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\n",
		"END:VEVENT\r\n",
		"BEGIN:VEVENT\r\nUID:cancelled-day\r\nDTSTAMP:20300101T000000Z\r\n",
		"RECURRENCE-ID:20300102T100000Z\r\nDTSTART:20300102T100000Z\r\n",
		"STATUS:CANCELLED\r\nSUMMARY:Standup\r\n",
		"BEGIN:VALARM\r\nACTION:EMAIL\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\n",
		"END:VEVENT\r\nEND:VCALENDAR\r\n",
	);
	put(&root, "cancelled-day.ics", ics);
	let sent = sink();
	scan(&root, "a_override", "20300101T094500Z", true, &sent);
	assert_eq!(sent.borrow().len(), 1);
	scan(&root, "a_override", "20300102T094500Z", false, &sent);
	assert_eq!(sent.borrow().len(), 1);
	scan(&root, "a_override", "20300103T094500Z", false, &sent);
	assert_eq!(sent.borrow().len(), 2);
}

#[test]
fn an_excluded_zoned_occurrence_is_not_sent_and_the_others_are() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_zoned_excluded");
	let zone = concat!(
		"BEGIN:VTIMEZONE\r\nTZID:Custom/Zone\r\n",
		"BEGIN:STANDARD\r\nDTSTART:19701025T030000\r\n",
		"RRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU\r\n",
		"TZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\nEND:STANDARD\r\n",
		"BEGIN:DAYLIGHT\r\nDTSTART:19700329T020000\r\n",
		"RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU\r\n",
		"TZOFFSETFROM:+0100\r\nTZOFFSETTO:+0200\r\nEND:DAYLIGHT\r\n",
		"END:VTIMEZONE\r\n",
	);
	let ics = event(
		"zoned-excluded",
		"20260326T100000",
		Some("FREQ=DAILY;COUNT=3"),
		"TRIGGER:-PT15M",
	)
	.replace(
		"DTSTART:20260326T100000",
		"DTSTART;TZID=Custom/Zone:20260326T100000",
	)
	.replace("BEGIN:VEVENT", &format!("{zone}BEGIN:VEVENT"))
	.replace(
		"END:VEVENT",
		"EXDATE;TZID=Custom/Zone:20260327T100000\r\nEND:VEVENT",
	);
	put(&root, "zoned-excluded.ics", &ics);
	let sent = sink();
	scan(&root, "a_zoned_excluded", "20260326T084500Z", true, &sent);
	assert_eq!(sent.borrow().len(), 1);
	scan(&root, "a_zoned_excluded", "20260327T084500Z", false, &sent);
	assert_eq!(sent.borrow().len(), 1);
	scan(&root, "a_zoned_excluded", "20260328T084500Z", false, &sent);
	assert_eq!(sent.borrow().len(), 2);
}

#[test]
fn an_override_in_another_file_moves_the_series_occurrence() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_moved");
	put(
		&root,
		"series.ics",
		&event(
			"weekly",
			"20300101T100000Z",
			Some("FREQ=DAILY"),
			"TRIGGER:-PT15M",
		),
	);
	put(
		&root,
		"moved.ics",
		concat!(
			"BEGIN:VCALENDAR\r\nVERSION:2.0\r\n",
			"BEGIN:VEVENT\r\nUID:weekly\r\nDTSTAMP:20300101T000000Z\r\n",
			"RECURRENCE-ID:20300102T100000Z\r\nDTSTART:20300102T130000Z\r\n",
			"SUMMARY:Moved\r\n",
			"BEGIN:VALARM\r\nACTION:EMAIL\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\n",
			"END:VEVENT\r\nEND:VCALENDAR\r\n",
		),
	);
	let sent = sink();
	scan(&root, "a_moved", "20300102T094500Z", false, &sent);
	assert!(sent.borrow().is_empty());
	scan(&root, "a_moved", "20300102T124500Z", false, &sent);
	assert_eq!(sent.borrow().len(), 1);
}

/// A daily event at 10:00 from 1 January 2026 in `zone` (floating when none),
/// with `until` as its `UNTIL`.
fn daily_until(zone: Option<&str>, until: &str) -> String {
	let ics = event(
		"until-case",
		"20260101T100000",
		Some("FREQ=DAILY"),
		"TRIGGER:-PT15M",
	)
	.replace(
		"RRULE:FREQ=DAILY",
		&format!("RRULE:FREQ=DAILY;UNTIL={until}"),
	);
	match zone {
		Some(zone) => ics.replace(
			"DTSTART:20260101T100000",
			&format!("DTSTART;TZID={zone}:20260101T100000"),
		),
		None => ics,
	}
}

#[test]
fn an_until_in_utc_keeps_the_last_occurrence_east_of_utc() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_until_madrid");
	// 10:00 in Madrid on 3 January is 09:00 UTC, the `UNTIL` itself.
	put(
		&root,
		"madrid.ics",
		&daily_until(Some("Europe/Madrid"), "20260103T090000Z"),
	);
	let sent = sink();
	scan(&root, "a_until_madrid", "20260103T084500Z", true, &sent);
	assert_eq!(sent.borrow().len(), 1);
}

#[test]
fn an_until_in_utc_gains_no_occurrence_west_of_utc() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_until_bogota");
	// 07:00 in Bogota on 3 January is before the 10:00 occurrence of that day.
	put(
		&root,
		"bogota.ics",
		&daily_until(Some("America/Bogota"), "20260103T120000Z"),
	);
	let sent = sink();
	scan(&root, "a_until_bogota", "20260103T144500Z", true, &sent);
	assert!(sent.borrow().is_empty());
}

#[test]
fn a_date_until_includes_its_whole_day_in_the_zone() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_until_date");
	put(
		&root,
		"date.ics",
		&daily_until(Some("Europe/Madrid"), "20260103"),
	);
	let sent = sink();
	scan(&root, "a_until_date", "20260103T084500Z", true, &sent);
	assert_eq!(sent.borrow().len(), 1);
}

#[test]
fn a_floating_until_is_read_as_written() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_until_floating");
	put(&root, "floating.ics", &daily_until(None, "20260103T100000"));
	let sent = sink();
	scan(&root, "a_until_floating", "20260103T094500Z", true, &sent);
	assert_eq!(sent.borrow().len(), 1);
}

#[test]
fn a_daily_series_started_in_2000_alarms_its_occurrence_in_2030() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_daily_2000");
	put(
		&root,
		"daily.ics",
		&event(
			"daily-2000",
			"20000101T100000",
			Some("FREQ=DAILY"),
			"TRIGGER:-PT15M",
		),
	);
	let sent = sink();
	scan(&root, "a_daily_2000", "20300101T094500Z", false, &sent);
	assert_eq!(sent.borrow().len(), 1);
}

#[test]
fn a_date_only_override_silences_the_occurrence_of_its_day_and_sends_its_own() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_date_override");
	let ics = concat!(
		"BEGIN:VCALENDAR\r\nVERSION:2.0\r\n",
		"BEGIN:VEVENT\r\nUID:date-moved\r\nDTSTAMP:20300101T000000Z\r\n",
		"DTSTART:20300101T100000Z\r\nSUMMARY:Standup\r\n",
		"ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:bob@example.org\r\n",
		"RRULE:FREQ=DAILY;COUNT=3\r\n",
		"BEGIN:VALARM\r\nACTION:EMAIL\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\n",
		"END:VEVENT\r\n",
		"BEGIN:VEVENT\r\nUID:date-moved\r\nDTSTAMP:20300101T000000Z\r\n",
		"RECURRENCE-ID;VALUE=DATE:20300102\r\nDTSTART:20300102T130000Z\r\n",
		"SUMMARY:Moved\r\n",
		"BEGIN:VALARM\r\nACTION:EMAIL\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\n",
		"END:VEVENT\r\nEND:VCALENDAR\r\n",
	);
	put(&root, "date-moved.ics", ics);
	let sent = sink();
	scan(&root, "a_date_override", "20300101T094500Z", true, &sent);
	assert_eq!(sent.borrow().len(), 1);
	// The replaced occurrence of the second day is not sent at its time.
	scan(&root, "a_date_override", "20300102T094500Z", false, &sent);
	assert_eq!(sent.borrow().len(), 1);
	// The moved occurrence sends its own alarm at 12:45.
	scan(&root, "a_date_override", "20300102T124500Z", false, &sent);
	assert_eq!(sent.borrow().len(), 2);
}

#[test]
fn a_trigger_longer_than_a_week_reaches_each_occurrence_once() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_long_lead");
	let ics = event(
		"monthly",
		"20300215T100000Z",
		Some("FREQ=MONTHLY;COUNT=3"),
		"TRIGGER:-P14D",
	);
	put(&root, "monthly.ics", &ics);
	let sent = sink();
	scan(&root, "a_long_lead", "20300201T100000Z", true, &sent);
	assert_eq!(sent.borrow().len(), 1);
	// The look after a restart sends nothing that went out before it.
	scan(&root, "a_long_lead", "20300201T100100Z", true, &sent);
	assert_eq!(sent.borrow().len(), 1);
	scan(&root, "a_long_lead", "20300301T100000Z", false, &sent);
	assert_eq!(sent.borrow().len(), 2);
}

#[test]
fn an_alarm_that_cannot_be_due_again_is_forgotten() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_forgotten");
	put(
		&root,
		"one.ics",
		&event("one", "20300101T100000Z", None, "TRIGGER:-PT15M"),
	);
	let sent = sink();
	scan(&root, "a_forgotten", "20300101T094500Z", true, &sent);
	scan(&root, "a_forgotten", "20300101T104500Z", false, &sent);
	assert_eq!(keys(&root), 1);
	scan(&root, "a_forgotten", "20300101T104501Z", false, &sent);
	assert_eq!(keys(&root), 0);
	assert_eq!(sent.borrow().len(), 1);
}

#[test]
fn a_state_written_without_limits_sends_nothing_again() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_no_limits");
	put(
		&root,
		"one.ics",
		&event("one", "20300101T100000Z", None, "TRIGGER:-PT15M"),
	);
	let sent = sink();
	scan(&root, "a_no_limits", "20300101T094500Z", true, &sent);
	let path = state_path(&root);
	let written = fs::read(&path).expect("state");
	let mut state: serde_json::Value = serde_json::from_slice(&written).expect("json");
	state.as_object_mut().expect("object").remove("until");
	fs::write(&path, state.to_string()).expect("state");
	scan(&root, "a_no_limits", "20300101T095000Z", true, &sent);
	assert_eq!(sent.borrow().len(), 1);
	assert_eq!(keys(&root), 1);
}

#[test]
fn a_series_with_a_count_begun_long_ago_is_still_sent() {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), "a_old_count");
	// The first Tuesday of each month since 2000; 1 January 2030 is one.
	put(
		&root,
		"one.ics",
		&event(
			"monthly",
			"20000104T100000Z",
			Some("FREQ=MONTHLY;BYDAY=1TU;COUNT=600"),
			"TRIGGER:PT0S",
		),
	);
	let sent = sink();
	scan(&root, "a_old_count", "20300101T100000Z", false, &sent);
	assert_eq!(sent.borrow().len(), 1);
}

/// A daily event at 02:30 in Madrid from `first`, scanned every minute around
/// each of `instants`: the count sent after each day.
fn around_a_clock_change(name: &str, first: &str, instants: [&str; 3]) {
	let data = tempfile::tempdir().expect("tempdir");
	let root = account(data.path(), name);
	let ics = event(name, first, Some("FREQ=DAILY"), "TRIGGER:PT0S").replace(
		&format!("DTSTART:{first}"),
		&format!("DTSTART;TZID=Europe/Madrid:{first}"),
	);
	put(&root, "one.ics", &ics);
	let sent = sink();
	for (day, instant) in instants.into_iter().enumerate() {
		let due = at(instant);
		for now in [due - 60, due, due + 60, due + 3600] {
			let before = sent.borrow().len();
			scan_account(&root, name, now, OWNER, false, &deliver_into(&sent));
			let new = sent.borrow().len() - before;
			assert_eq!(new, usize::from(now == due), "{instant} at {}", now - due);
		}
		assert_eq!(sent.borrow().len(), day + 1);
	}
}

#[test]
fn a_time_the_clocks_skip_is_alarmed_once_an_hour_later() {
	// 02:30 does not exist on 29 March: it is 03:30, 01:30 UTC.
	around_a_clock_change(
		"a_missing_hour",
		"20260329T023000",
		["20260329T013000Z", "20260330T003000Z", "20260331T003000Z"],
	);
}

#[test]
fn a_time_the_clocks_repeat_is_alarmed_once_the_first_time() {
	// 02:30 happens twice on 25 October: the first is 00:30 UTC.
	around_a_clock_change(
		"a_repeated_hour",
		"20261025T023000",
		["20261025T003000Z", "20261026T013000Z", "20261027T013000Z"],
	);
}
