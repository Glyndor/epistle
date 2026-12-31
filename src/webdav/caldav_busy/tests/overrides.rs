//! A component with a `RECURRENCE-ID` stands for that instance alone, whatever
//! `RRULE` or `RDATE` it also carries: in free-busy and in `calendar-query`.

use super::zones::{busy, component, free_busy, periods, put_and_report, query};

/// A series of one hour on each of `count` days from `first`, and one
/// component with the `RECURRENCE-ID` of `replaced`, moved to `moved`, that
/// also carries `extra`.
fn replaced(first: &str, count: u32, replaced: &str, moved: &str, extra: &str) -> String {
	component(
		"s",
		&[
			&format!("DTSTART:{first}"),
			"DURATION:PT1H",
			&format!("RRULE:FREQ=DAILY;COUNT={count}"),
		],
	) + &component(
		"s",
		&[
			&format!("RECURRENCE-ID:{replaced}"),
			&format!("DTSTART:{moved}"),
			"DURATION:PT1H",
			extra,
		],
	)
}

async fn matched(event: &str, from: &str, to: &str) -> bool {
	put_and_report(event, &query(from, to))
		.await
		.contains("/cal/a.ics")
}

#[tokio::test]
async fn an_override_with_a_rule_adds_no_days() {
	let text = replaced(
		"20270101T090000Z",
		10,
		"20270103T090000Z",
		"20270103T140000Z",
		"RRULE:FREQ=DAILY;COUNT=5",
	);
	let days = [1, 2, 4, 5, 6, 7, 8, 9, 10];
	let mut expected: Vec<(String, String)> = days
		.iter()
		.map(|day| {
			(
				format!("202701{day:02}T090000Z"),
				format!("202701{day:02}T100000Z"),
			)
		})
		.collect();
	expected.insert(2, ("20270103T140000Z".into(), "20270103T150000Z".into()));
	let expected: Vec<(&str, &str)> = expected
		.iter()
		.map(|(from, to)| (from.as_str(), to.as_str()))
		.collect();
	assert_eq!(
		busy(text, "20270101T000000Z", "20270120T000000Z").await,
		Ok(periods(&expected))
	);
}

#[tokio::test]
async fn calendar_query_does_not_find_the_replaced_time_or_an_added_one() {
	let text = replaced(
		"20270101T090000Z",
		3,
		"20270102T090000Z",
		"20270102T140000Z",
		"RRULE:FREQ=DAILY;COUNT=5",
	);
	assert!(matched(&text, "20270102T133000Z", "20270102T160000Z").await);
	assert!(!matched(&text, "20270102T080000Z", "20270102T110000Z").await);
	assert!(!matched(&text, "20270104T000000Z", "20270110T000000Z").await);
}

#[tokio::test]
async fn an_override_with_a_date_list_adds_no_days() {
	let text = replaced(
		"20270101T090000Z",
		3,
		"20270102T090000Z",
		"20270102T140000Z",
		"RDATE:20270105T090000Z,20270106T090000Z",
	);
	assert_eq!(
		busy(text.clone(), "20270101T000000Z", "20270110T000000Z").await,
		Ok(periods(&[
			("20270101T090000Z", "20270101T100000Z"),
			("20270102T140000Z", "20270102T150000Z"),
			("20270103T090000Z", "20270103T100000Z"),
		]))
	);
	assert!(!matched(&text, "20270104T000000Z", "20270110T000000Z").await);
}

#[tokio::test]
async fn an_instance_moved_out_of_the_range_leaves_its_time_free() {
	let text = replaced(
		"20270301T100000Z",
		3,
		"20270302T100000Z",
		"20270320T100000Z",
		"RRULE:FREQ=DAILY;COUNT=3",
	);
	assert_eq!(
		busy(text.clone(), "20270301T000000Z", "20270310T000000Z").await,
		Ok(periods(&[
			("20270301T100000Z", "20270301T110000Z"),
			("20270303T100000Z", "20270303T110000Z"),
		]))
	);
	let day = free_busy("20270302T000000Z", "20270303T000000Z");
	assert!(!put_and_report(&text, &day).await.contains("FREEBUSY;"));
	assert!(!matched(&text, "20270302T000000Z", "20270303T000000Z").await);
	assert!(matched(&text, "20270320T000000Z", "20270321T000000Z").await);
}

#[tokio::test]
async fn an_instance_moved_into_the_range_is_the_only_one_there() {
	let text = replaced(
		"20270401T100000Z",
		3,
		"20270402T100000Z",
		"20270303T100000Z",
		"RRULE:FREQ=DAILY;COUNT=3",
	);
	assert_eq!(
		busy(text.clone(), "20270301T000000Z", "20270310T000000Z").await,
		Ok(periods(&[("20270303T100000Z", "20270303T110000Z")]))
	);
	assert!(matched(&text, "20270303T000000Z", "20270304T000000Z").await);
	assert!(!matched(&text, "20270304T000000Z", "20270310T000000Z").await);
	assert!(!matched(&text, "20270402T000000Z", "20270403T000000Z").await);
}

#[tokio::test]
async fn a_cancellation_from_an_occurrence_on_frees_the_later_ones() {
	let series = component(
		"s",
		&[
			"DTSTART:20270301T100000Z",
			"DURATION:PT1H",
			"RRULE:FREQ=DAILY;COUNT=5",
		],
	);
	let id = "RECURRENCE-ID;RANGE=THISANDFUTURE:20270303T100000Z";
	let day = "RECURRENCE-ID;VALUE=DATE;RANGE=THISANDFUTURE:20270303";
	let kept = Ok(periods(&[
		("20270301T100000Z", "20270301T110000Z"),
		("20270302T100000Z", "20270302T110000Z"),
	]));
	for cancelled in [
		vec![id, "STATUS:CANCELLED", "DTSTART:20270303T100000Z"],
		vec![id, "STATUS:CANCELLED"],
		vec![day, "STATUS:CANCELLED"],
	] {
		let event = series.clone() + &component("s", &cancelled);
		assert_eq!(
			busy(event, "20270301T000000Z", "20270310T000000Z").await,
			kept,
			"{cancelled:?}"
		);
	}
	let event = series + &component("s", &[id, "STATUS:CANCELLED"]);
	let body = put_and_report(&event, &query("20270304T000000Z", "20270306T000000Z")).await;
	assert!(!body.contains("/cal/a.ics"), "{body}");
}
