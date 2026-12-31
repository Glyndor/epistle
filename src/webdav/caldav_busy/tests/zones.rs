//! Time zones, floating times and the exceptions of a series: what counts as
//! busy, and that `calendar-query` agrees.

use super::base::*;
use super::{BusyError, Limits, free_busy_within};
use crate::webdav::test_support::{MKCOL_CALENDAR, send_as_alice, test_app};
use axum::http::StatusCode;

/// A zone of this test's own with the rules of central Europe.
const EUROPE: &str = "BEGIN:VTIMEZONE\r\nTZID:Custom/Zone\r\n\
BEGIN:STANDARD\r\nDTSTART:19701025T030000\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\n\
RRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU\r\nEND:STANDARD\r\n\
BEGIN:DAYLIGHT\r\nDTSTART:19700329T020000\r\nTZOFFSETFROM:+0100\r\nTZOFFSETTO:+0200\r\n\
RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU\r\nEND:DAYLIGHT\r\nEND:VTIMEZONE\r\n";

/// Five hours west of UTC, the whole year.
const WEST: &str = "BEGIN:VTIMEZONE\r\nTZID:Test/West\r\nBEGIN:STANDARD\r\n\
DTSTART:19700101T000000\r\nTZOFFSETFROM:-0500\r\nTZOFFSETTO:-0500\r\n\
END:STANDARD\r\nEND:VTIMEZONE\r\n";

pub(super) fn component(uid: &str, lines: &[&str]) -> String {
	format!(
		"BEGIN:VEVENT\r\nUID:{uid}\r\n{}\r\nEND:VEVENT\r\n",
		lines.join("\r\n")
	)
}

pub(super) fn periods(list: &[(&str, &str)]) -> Vec<(i64, i64)> {
	list.iter().map(|(from, to)| (dt(from), dt(to))).collect()
}

pub(super) async fn busy(text: String, from: &str, to: &str) -> Result<Vec<(i64, i64)>, BusyError> {
	let dir = calendar_with(&[("a.ics", text)]);
	scan_roomy(&dir, from, to).await
}

fn weekly(zone: &str, tzid: &str, first: &str) -> String {
	let start = format!("DTSTART;TZID={tzid}:{first}");
	zone.to_string() + &component("w", &[&start, "DURATION:PT1H", "RRULE:FREQ=WEEKLY;COUNT=2"])
}

#[tokio::test]
async fn a_weekly_time_keeps_its_wall_clock_across_both_changes() {
	let spring = weekly(EUROPE, "Custom/Zone", "20270322T090000");
	assert_eq!(
		busy(spring, "20270320T000000Z", "20270405T000000Z").await,
		Ok(periods(&[
			("20270322T080000Z", "20270322T090000Z"),
			("20270329T070000Z", "20270329T080000Z"),
		]))
	);
	let autumn = weekly(EUROPE, "Custom/Zone", "20271025T090000");
	assert_eq!(
		busy(autumn, "20271024T000000Z", "20271106T000000Z").await,
		Ok(periods(&[
			("20271025T070000Z", "20271025T080000Z"),
			("20271101T080000Z", "20271101T090000Z"),
		]))
	);
}

#[tokio::test]
async fn a_time_that_is_skipped_moves_forward_and_one_that_repeats_is_the_first() {
	let skipped = EUROPE.to_string()
		+ &component(
			"a",
			&["DTSTART;TZID=Custom/Zone:20270328T023000", "DURATION:PT30M"],
		);
	assert_eq!(
		busy(skipped, "20270327T000000Z", "20270329T000000Z").await,
		Ok(periods(&[("20270328T013000Z", "20270328T020000Z")]))
	);
	let repeated = EUROPE.to_string()
		+ &component(
			"a",
			&["DTSTART;TZID=Custom/Zone:20271031T023000", "DURATION:PT30M"],
		);
	assert_eq!(
		busy(repeated, "20271030T000000Z", "20271101T000000Z").await,
		Ok(periods(&[("20271031T003000Z", "20271031T010000Z")]))
	);
}

#[tokio::test]
async fn an_unknown_zone_without_a_definition_is_busy_at_every_offset() {
	for tzid in ["Nowhere/Zone", "\"(UTC-05:00) Nowhere\""] {
		let start = format!("DTSTART;TZID={tzid}:20270301T080000");
		let end = format!("DTEND;TZID={tzid}:20270301T090000");
		assert_eq!(
			busy(
				component("a", &[&start, &end]),
				"20270225T000000Z",
				"20270305T000000Z"
			)
			.await,
			Ok(periods(&[("20270228T180000Z", "20270301T210000Z")])),
			"{tzid}"
		);
	}
}

#[tokio::test]
async fn a_hostile_zone_definition_is_refused_not_read_as_free() {
	let event = component(
		"a",
		&["DTSTART;TZID=Custom/Zone:20270301T080000", "DURATION:PT1H"],
	);
	let hourly = EUROPE.replace("FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU", "FREQ=HOURLY") + &event;
	assert_eq!(
		busy(hourly, "20270301T000000Z", "20270302T000000Z").await,
		Err(BusyError::Unsupported)
	);
	let listed = vec!["19800101T000000"; 100].join(",");
	let long = WEST
		.replace("Test/West", "Custom/Zone")
		.replace("END:STANDARD", &format!("RDATE:{listed}\r\nEND:STANDARD"))
		+ &event;
	let dir = calendar_with(&[("a.ics", long)]);
	assert_eq!(
		scan(&dir, "20270301T000000Z", "20270302T000000Z").await,
		Err(BusyError::TooMuchWork)
	);
}

#[tokio::test]
async fn floating_and_all_day_times_are_read_in_the_calendars_zone() {
	let text = component("a", &["DTSTART:20270301T080000", "DTEND:20270301T090000"])
		+ &component("b", &["DTSTART;VALUE=DATE:20270303"]);
	let dir = calendar_with(&[("a.ics", text)]);
	std::fs::write(dir.path().join(".calendar-timezone"), WEST).expect("write");
	assert_eq!(
		scan_roomy(&dir, "20270301T000000Z", "20270310T000000Z").await,
		Ok(periods(&[
			("20270301T130000Z", "20270301T140000Z"),
			("20270303T050000Z", "20270304T050000Z"),
		]))
	);
}

#[tokio::test]
async fn a_calendar_without_a_zone_takes_the_accounts() {
	let account = tempfile::tempdir().expect("tempdir");
	let calendar = account.path().join("cal");
	std::fs::create_dir(&calendar).expect("dir");
	std::fs::write(account.path().join(".calendar-timezone"), WEST).expect("write");
	let event = component("a", &["DTSTART:20270301T080000", "DURATION:PT1H"]);
	std::fs::write(calendar.join("a.ics"), event).expect("write");
	let answer = free_busy_within(
		&[calendar],
		account.path(),
		dt("20270301T000000Z"),
		dt("20270302T000000Z"),
		Limits {
			items: 10_000,
			..small()
		},
	)
	.await
	.expect("answered");
	assert_eq!(
		answer.busy,
		periods(&[("20270301T130000Z", "20270301T140000Z")])
	);
}

/// A daily series of five hours from 1 March with one date excluded, one
/// occurrence moved and made longer, and one cancelled.
fn exceptions() -> String {
	component(
		"s",
		&[
			"DTSTART:20270301T100000Z",
			"DTEND:20270301T110000Z",
			"RRULE:FREQ=DAILY;COUNT=5",
			"EXDATE:20270302T100000Z",
		],
	) + &component(
		"s",
		&[
			"RECURRENCE-ID:20270303T100000Z",
			"DTSTART:20270303T150000Z",
			"DTEND:20270303T170000Z",
		],
	) + &component(
		"s",
		&[
			"RECURRENCE-ID:20270304T100000Z",
			"DTSTART:20270304T100000Z",
			"STATUS:CANCELLED",
		],
	)
}

#[tokio::test]
async fn excluded_moved_and_cancelled_occurrences_are_read_as_such() {
	assert_eq!(
		busy(exceptions(), "20270301T000000Z", "20270310T000000Z").await,
		Ok(periods(&[
			("20270301T100000Z", "20270301T110000Z"),
			("20270303T150000Z", "20270303T170000Z"),
			("20270305T100000Z", "20270305T110000Z"),
		]))
	);
}

#[tokio::test]
async fn an_override_for_this_and_future_moves_the_later_occurrences() {
	let text = component(
		"s",
		&[
			"DTSTART:20270301T100000Z",
			"DTEND:20270301T110000Z",
			"RRULE:FREQ=DAILY;COUNT=4",
		],
	) + &component(
		"s",
		&[
			"RECURRENCE-ID;RANGE=THISANDFUTURE:20270303T100000Z",
			"DTSTART:20270303T120000Z",
			"DTEND:20270303T123000Z",
		],
	);
	assert_eq!(
		busy(text, "20270301T000000Z", "20270310T000000Z").await,
		Ok(periods(&[
			("20270301T100000Z", "20270301T110000Z"),
			("20270302T100000Z", "20270302T110000Z"),
			("20270303T120000Z", "20270303T123000Z"),
			("20270304T120000Z", "20270304T123000Z"),
		]))
	);
}

#[tokio::test]
async fn a_date_recurrence_id_on_a_timed_series_replaces_that_days_occurrence() {
	let text = component(
		"s",
		&[
			"DTSTART:20270301T100000Z",
			"DTEND:20270301T110000Z",
			"RRULE:FREQ=DAILY;COUNT=4",
		],
	) + &component(
		"s",
		&[
			"RECURRENCE-ID;VALUE=DATE:20270302",
			"DTSTART:20270302T150000Z",
			"DTEND:20270302T160000Z",
		],
	);
	assert_eq!(
		busy(text, "20270301T000000Z", "20270310T000000Z").await,
		Ok(periods(&[
			("20270301T100000Z", "20270301T110000Z"),
			("20270302T150000Z", "20270302T160000Z"),
			("20270303T100000Z", "20270303T110000Z"),
			("20270304T100000Z", "20270304T110000Z"),
		]))
	);
}

#[tokio::test]
async fn cancelled_and_transparent_events_take_no_time() {
	let text = component(
		"a",
		&[
			"DTSTART:20270301T100000Z",
			"DURATION:PT1H",
			"STATUS:CANCELLED",
		],
	) + &component(
		"b",
		&[
			"DTSTART:20270301T120000Z",
			"DURATION:PT1H",
			"TRANSP:TRANSPARENT",
		],
	);
	assert_eq!(
		busy(text, "20270301T000000Z", "20270302T000000Z").await,
		Ok(vec![])
	);
}

#[tokio::test]
async fn a_period_date_has_its_own_length_and_a_date_until_includes_its_day() {
	let text = component(
		"a",
		&[
			"DTSTART:20270301T100000Z",
			"DTEND:20270301T110000Z",
			"RDATE;VALUE=PERIOD:20270302T100000Z/PT3H,20270303T100000Z/20270303T103000Z",
		],
	);
	assert_eq!(
		busy(text, "20270301T000000Z", "20270310T000000Z").await,
		Ok(periods(&[
			("20270301T100000Z", "20270301T110000Z"),
			("20270302T100000Z", "20270302T130000Z"),
			("20270303T100000Z", "20270303T103000Z"),
		]))
	);
	let until = component(
		"a",
		&[
			"DTSTART:20270301T100000Z",
			"DURATION:PT1H",
			"RRULE:FREQ=DAILY;UNTIL=20270303",
		],
	);
	assert_eq!(
		busy(until, "20270301T000000Z", "20270310T000000Z")
			.await
			.map(|found| found.len()),
		Ok(3)
	);
}

pub(super) async fn put_and_report(event: &str, report: &str) -> String {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = test_app(dir.path());
	let (status, _) = send_as_alice(&app, "MKCOL", "/cal/", &[], MKCOL_CALENDAR).await;
	assert_eq!(status, StatusCode::CREATED);
	let ics = format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\n{event}END:VCALENDAR\r\n");
	let (status, _) = send_as_alice(&app, "PUT", "/cal/a.ics", &[], ics.as_bytes()).await;
	assert_eq!(status, StatusCode::CREATED);
	let (status, body) = send_as_alice(
		&app,
		"REPORT",
		"/cal/",
		&[("Depth", "1")],
		report.as_bytes(),
	)
	.await;
	assert!(status.is_success(), "{status}: {body}");
	body
}

pub(super) fn free_busy(from: &str, to: &str) -> String {
	format!(
		"<C:free-busy-query xmlns:C=\"urn:ietf:params:xml:ns:caldav\">\
		<C:time-range start=\"{from}\" end=\"{to}\"/></C:free-busy-query>"
	)
}

pub(super) fn query(from: &str, to: &str) -> String {
	format!(
		"<C:calendar-query xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\">\
		<D:prop><D:getetag/></D:prop><C:filter><C:comp-filter name=\"VCALENDAR\">\
		<C:comp-filter name=\"VEVENT\"><C:time-range start=\"{from}\" end=\"{to}\"/>\
		</C:comp-filter></C:comp-filter></C:filter></C:calendar-query>"
	)
}

#[tokio::test]
async fn a_tentative_event_is_reported_as_tentative() {
	let event = component(
		"a",
		&[
			"DTSTART:20270301T100000Z",
			"DURATION:PT1H",
			"STATUS:TENTATIVE",
		],
	);
	let body = put_and_report(&event, &free_busy("20270301T000000Z", "20270302T000000Z")).await;
	assert!(
		body.contains("FREEBUSY;FBTYPE=BUSY-TENTATIVE:20270301T100000Z/20270301T110000Z"),
		"{body}"
	);
}

#[tokio::test]
async fn a_calendar_query_sees_the_same_exceptions() {
	let excluded = put_and_report(
		&exceptions(),
		&query("20270302T000000Z", "20270303T000000Z"),
	)
	.await;
	assert!(!excluded.contains("a.ics"), "{excluded}");
	let moved = put_and_report(
		&exceptions(),
		&query("20270303T160000Z", "20270303T163000Z"),
	)
	.await;
	assert!(moved.contains("a.ics"), "{moved}");
}

#[cfg(unix)]
#[tokio::test]
async fn a_zoned_event_is_busy_at_its_instant_and_a_query_agrees() {
	let event = component(
		"a",
		&[
			"DTSTART;TZID=America/Bogota:20270301T080000",
			"DURATION:PT1H",
		],
	);
	let body = put_and_report(&event, &free_busy("20270301T130000Z", "20270301T140000Z")).await;
	assert!(
		body.contains("FREEBUSY;FBTYPE=BUSY:20270301T130000Z/20270301T140000Z"),
		"{body}"
	);
	let inside = put_and_report(&event, &query("20270301T130000Z", "20270301T140000Z")).await;
	assert!(inside.contains("a.ics"), "{inside}");
	let outside = put_and_report(&event, &query("20270301T080000Z", "20270301T090000Z")).await;
	assert!(!outside.contains("a.ics"), "{outside}");
}

#[cfg(unix)]
#[tokio::test]
async fn zones_east_of_utc_and_names_from_desktop_clients_are_resolved() {
	for (tzid, from, to) in [
		("Asia/Tokyo", "20270228T230000Z", "20270301T000000Z"),
		("Europe/Madrid", "20270301T070000Z", "20270301T080000Z"),
		("Australia/Sydney", "20270228T210000Z", "20270228T220000Z"),
		(
			"SA Pacific Standard Time",
			"20270301T130000Z",
			"20270301T140000Z",
		),
	] {
		let start = format!("DTSTART;TZID={tzid}:20270301T080000");
		let event = component("a", &[&start, "DURATION:PT1H"]);
		assert_eq!(
			busy(event, "20270227T000000Z", "20270305T000000Z").await,
			Ok(periods(&[(from, to)])),
			"{tzid}"
		);
	}
}

#[tokio::test]
async fn an_rdate_of_another_value_type_than_dtstart_refuses_the_series() {
	let text = component(
		"a",
		&[
			"DTSTART:20300101T100000Z",
			"DURATION:PT1H",
			"RDATE;VALUE=DATE:20300115",
		],
	);
	assert_eq!(
		busy(text, "20300101T000000Z", "20300120T000000Z").await,
		Err(BusyError::Unsupported)
	);
}
