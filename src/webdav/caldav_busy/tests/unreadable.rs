//! What cannot be read is never answered as free or absent. `PUT` accepts each
//! of these objects, so both reports have to read them.

use super::BusyError;
use super::zones::{busy, component, periods, put_and_report, query};
use crate::webdav::test_support::{MKCOL_CALENDAR, send_as_alice, test_app};
use axum::http::StatusCode;

/// A zone whose definition this server does not evaluate.
const UNSUPPORTED: &str = "BEGIN:VTIMEZONE\r\nTZID:Custom/Zone\r\nBEGIN:STANDARD\r\n\
DTSTART:19700101T000000\r\nTZOFFSETFROM:+0100\r\nTZOFFSETTO:+0100\r\nRRULE:FREQ=HOURLY\r\n\
END:STANDARD\r\nEND:VTIMEZONE\r\n";

/// Both reports over `event`: free-busy refuses it, and a query for the range
/// answers that the object could not be searched.
async fn refused(event: String, from: &str, to: &str) {
	assert_eq!(
		busy(event.clone(), from, to).await,
		Err(BusyError::Unsupported),
		"{event}"
	);
	marked(&event, from, to).await;
}

async fn marked(event: &str, from: &str, to: &str) {
	let body = put_and_report(event, &query(from, to)).await;
	assert!(
		body.contains("/cal/a.ics") && body.contains("507"),
		"{event}{body}"
	);
}

#[tokio::test]
async fn a_start_that_cannot_be_read_is_not_free_time() {
	refused(
		component("a", &["DTSTART:tomorrow", "DURATION:PT1H"]),
		"20270301T000000Z",
		"20270302T000000Z",
	)
	.await;
	// The same in an override: the time it moved to is not known.
	let moved = component("s", &["DTSTART:20270301T100000Z", "DURATION:PT1H"])
		+ &component(
			"s",
			&[
				"RECURRENCE-ID:20270301T100000Z",
				"DTSTART:tomorrow",
				"DURATION:PT1H",
			],
		);
	assert_eq!(
		busy(moved, "20270302T000000Z", "20270303T000000Z").await,
		Err(BusyError::Unsupported)
	);
}

#[tokio::test]
async fn an_end_that_cannot_be_read_is_not_a_length_of_zero() {
	for end in ["DTEND:later", "DURATION:1H"] {
		refused(
			component("a", &["DTSTART:20270301T100000Z", end]),
			"20270301T103000Z",
			"20270301T110000Z",
		)
		.await;
	}
}

#[tokio::test]
async fn an_added_time_that_cannot_be_read_is_not_left_out() {
	for added in [
		"RDATE;TZID=Custom/Zone:20270305T100000",
		"RDATE;VALUE=PERIOD:20270305T100000Z/later",
		"RDATE:later",
	] {
		let event = UNSUPPORTED.to_string()
			+ &component("a", &["DTSTART:20270301T100000Z", "DURATION:PT1H", added]);
		refused(event, "20270305T000000Z", "20270306T000000Z").await;
	}
}

#[tokio::test]
async fn a_rule_that_cannot_be_read_is_not_one_occurrence() {
	for rule in ["RRULE:FREQ=SOMETIMES", "RRULE:daily"] {
		refused(
			component("a", &["DTSTART:20270301T100000Z", "DURATION:PT1H", rule]),
			"20270305T000000Z",
			"20270306T000000Z",
		)
		.await;
	}
}

#[tokio::test]
async fn a_cancelled_occurrence_needs_no_start_to_be_free() {
	let event = component(
		"s",
		&[
			"DTSTART:20270301T100000Z",
			"DURATION:PT1H",
			"RRULE:FREQ=DAILY;COUNT=3",
		],
	) + &component("s", &["RECURRENCE-ID:20270302T100000Z", "STATUS:CANCELLED"]);
	assert_eq!(
		busy(event.clone(), "20270301T000000Z", "20270310T000000Z").await,
		Ok(periods(&[
			("20270301T100000Z", "20270301T110000Z"),
			("20270303T100000Z", "20270303T110000Z"),
		]))
	);
	let body = put_and_report(&event, &query("20270302T000000Z", "20270303T000000Z")).await;
	assert!(!body.contains("/cal/a.ics"), "{body}");
}

#[tokio::test]
async fn a_rule_part_that_is_not_evaluated_never_answers_no() {
	// The hundredth day of 2027 is 10 April.
	let event = component(
		"a",
		&[
			"DTSTART:20270101T100000Z",
			"DURATION:PT1H",
			"RRULE:FREQ=YEARLY;BYYEARDAY=1,100;UNTIL=20290101T000000Z",
		],
	);
	refused(event.clone(), "20270410T000000Z", "20270411T000000Z").await;
	// No occurrence can come before the first one or after the last.
	for (from, to) in [
		("20260101T000000Z", "20260201T000000Z"),
		("20300101T000000Z", "20300201T000000Z"),
	] {
		let body = put_and_report(&event, &query(from, to)).await;
		assert!(!body.contains("/cal/a.ics"), "{from} {body}");
	}
}

#[tokio::test]
async fn an_event_that_cannot_be_searched_does_not_spoil_the_others() {
	let dir = tempfile::tempdir().expect("tempdir");
	let app = test_app(dir.path());
	let (status, _) = send_as_alice(&app, "MKCOL", "/cal/", &[], MKCOL_CALENDAR).await;
	assert_eq!(status, StatusCode::CREATED);
	for (name, start, rule) in [
		("secondly", "20270101T100000Z", "RRULE:FREQ=SECONDLY"),
		("one", "20270305T100000Z", "SUMMARY:first good one"),
		("two", "20270305T120000Z", "SUMMARY:second good one"),
	] {
		let start = format!("DTSTART:{start}");
		let event = component(name, &[&start, "DURATION:PT1H", rule]);
		let ics = format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\n{event}END:VCALENDAR\r\n");
		let path = format!("/cal/{name}.ics");
		let (status, _) = send_as_alice(&app, "PUT", &path, &[], ics.as_bytes()).await;
		assert_eq!(status, StatusCode::CREATED);
	}
	let report = query("20270305T000000Z", "20270306T000000Z")
		.replace("<D:getetag/>", "<D:getetag/><C:calendar-data/>");
	let (status, body) = send_as_alice(
		&app,
		"REPORT",
		"/cal/",
		&[("Depth", "1")],
		report.as_bytes(),
	)
	.await;
	assert_eq!(status, StatusCode::MULTI_STATUS, "{body}");
	let answers: Vec<&str> = body.split("</D:response>").collect();
	let answer = |name: &str| {
		let href = format!("/cal/{name}.ics</D:href>");
		let mut found = answers.iter().filter(|part| part.contains(&href));
		let part = found.next().expect("an answer for the href");
		assert!(found.next().is_none(), "{body}");
		*part
	};
	assert!(answer("secondly").contains("507"), "{body}");
	for (name, summary) in [("one", "first good one"), ("two", "second good one")] {
		let part = answer(name);
		assert!(part.contains(summary) && !part.contains("507"), "{body}");
	}
}

#[tokio::test]
async fn an_override_of_an_occurrence_that_cannot_be_told_is_not_left_out() {
	let series = component(
		"s",
		&[
			"DTSTART:20270301T100000Z",
			"DURATION:PT1H",
			"RRULE:FREQ=DAILY;COUNT=3",
		],
	) + &component(
		"s",
		&[
			"RECURRENCE-ID;TZID=Custom/Zone:20270302T110000",
			"DTSTART:20270302T150000Z",
			"DURATION:PT1H",
		],
	);
	// No occurrence is in the range, so nothing else answers for the object.
	refused(
		UNSUPPORTED.to_string() + &series,
		"20270320T000000Z",
		"20270322T000000Z",
	)
	.await;
}
