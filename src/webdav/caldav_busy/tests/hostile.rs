//! Objects near the upload limit built to multiply one of their sizes by
//! another. Each is bounded in time and in the bytes it holds at once, for a
//! free-busy request and for a `calendar-query`.

use std::fmt::Write as _;
use std::time::{Duration, Instant};

use super::base::*;
use super::{BusyError, Limits, Period, Scan, collect_busy};
use crate::webdav::caldav_filter::{
	CalendarQueryFilter, CompFilter, MAX_QUERY_WORK, TimeRange, TooMuchWork, matches_within,
};
use crate::webdav::tz::retained;

/// The bytes an object may be uploaded with.
const UPLOAD: usize = 4 * 1024 * 1024;

/// Above what a debug build takes for one object, and far below what the
/// multiplied sizes would.
const TIME: Duration = Duration::from_secs(20);

/// The copies and lists reading one object may hold at once.
const BYTES: usize = 64 * 1024 * 1024;

fn bounded<T>(work: impl FnOnce() -> T) -> T {
	let started = Instant::now();
	let (result, peak) = crate::sieve::test_peak_bytes(work);
	let took = started.elapsed();
	assert!(took < TIME, "{took:?}");
	assert!(peak < BYTES, "{peak}");
	result
}

fn calendar(components: &str) -> String {
	let ics = format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\n{components}END:VCALENDAR\r\n");
	assert!(ics.len() <= UPLOAD, "{}", ics.len());
	ics
}

fn vevent(lines: &str) -> String {
	format!("BEGIN:VEVENT\r\nUID:u\r\n{lines}END:VEVENT\r\n")
}

fn busy(ics: &str, items: usize) -> Result<Vec<Period>, BusyError> {
	let limits = Limits { items, ..small() };
	let (from, to) = (dt("20270101T000000Z"), dt("20270201T000000Z"));
	bounded(|| {
		let mut scan = Scan::default();
		collect_busy(ics, from, to, &mut scan, limits).map(|()| scan.periods)
	})
}

/// A query with one time range per entry of `ranges`.
fn query(ics: &str, ranges: &[(&str, &str)], mut left: usize) -> Result<bool, TooMuchWork> {
	let components = ranges
		.iter()
		.map(|(start, end)| CompFilter {
			name: "VEVENT".to_string(),
			time_range: Some(TimeRange {
				start: dt(start),
				end: dt(end),
			}),
			..CompFilter::default()
		})
		.collect();
	let filter = CalendarQueryFilter { components };
	bounded(|| matches_within(&filter, ics, &mut left))
}

const JANUARY: (&str, &str) = ("20270101T000000Z", "20270201T000000Z");

#[test]
fn a_huge_tzid_over_a_long_list_of_dates_is_refused() {
	let tzid = "a".repeat(2 * 1024 * 1024);
	let dates = "20270102T080000,".repeat(120_000);
	for name in ["EXDATE", "RDATE"] {
		let ics = calendar(&vevent(&format!(
			"DTSTART:20270105T100000Z\r\n{name};TZID={tzid}:{dates}20270102T080000\r\n"
		)));
		assert_eq!(busy(&ics, 50_000), Err(BusyError::Unsupported));
		assert_eq!(
			query(&ics, &[JANUARY], MAX_QUERY_WORK),
			Err(TooMuchWork::Budget)
		);
	}
}

#[test]
fn more_dates_than_any_work_covers_are_not_stored() {
	let tzid = "a".repeat(255);
	let dates = "20270102T080000,".repeat(250_000);
	for name in ["EXDATE", "RDATE"] {
		let ics = calendar(&vevent(&format!(
			"DTSTART:20270105T100000Z\r\n{name};TZID={tzid}:{dates}20270102T080000\r\n"
		)));
		assert_eq!(busy(&ics, 50_000), Err(BusyError::TooMuchWork));
		assert_eq!(
			query(&ics, &[JANUARY], MAX_QUERY_WORK),
			Err(TooMuchWork::Budget)
		);
	}
}

/// A definition of `Test/Bad`, of some `bytes`, with the rule `rule`.
fn zone(bytes: usize, rule: &str) -> String {
	// Long lines: a query refuses an object of too many of them unread.
	let pad = format!("X-PAD:{}\r\n", "x".repeat(992)).repeat(bytes / 1000);
	format!(
		"BEGIN:VTIMEZONE\r\nTZID:Test/Bad\r\nBEGIN:STANDARD\r\nDTSTART:19700101T000000\r\n\
		TZOFFSETFROM:-0500\r\nTZOFFSETTO:-0500\r\n{rule}{pad}END:STANDARD\r\nEND:VTIMEZONE\r\n"
	)
}

/// An event that excludes `count` times of `Test/Bad`, one a line.
fn excluding(count: usize) -> String {
	let lines = "EXDATE;TZID=Test/Bad:20270102T080000\r\n".repeat(count);
	vevent(&format!(
		"DTSTART:20270105T100000Z\r\nDURATION:PT1H\r\n{lines}"
	))
}

#[test]
fn a_definition_that_fails_is_parsed_once() {
	let broken = zone(200_000, "RRULE:FREQ=SECONDLY\r\n");
	let ics = calendar(&format!("{broken}{}", excluding(99_000)));
	let (from, to) = (dt("20270105T100000Z"), dt("20270105T110000Z"));
	// The exclusions in it exclude nothing.
	assert_eq!(busy(&ics, 500_000), Ok(vec![(from, to)]));
	assert_eq!(query(&ics, &[JANUARY], 2_000_000), Ok(true));
	assert!(retained::most() < UPLOAD, "{}", retained::most());
}

#[test]
fn a_definition_the_work_does_not_cover_stops_at_once() {
	let large = zone(300_000, "");
	let ics = calendar(&format!("{large}{}", excluding(99_000)));
	// Room for the list of exclusions, not for reading the definition.
	assert_eq!(busy(&ics, 99_500), Err(BusyError::TooMuchWork));
	assert_eq!(query(&ics, &[JANUARY], 99_500), Err(TooMuchWork::Budget));
}

#[test]
fn a_large_definition_is_charged_for_each_range_it_is_read_for() {
	let large = zone(3_900_000, "");
	let event = vevent("DTSTART;TZID=Test/Bad:20270105T100000\r\nDURATION:PT1H\r\n");
	let ics = calendar(&format!("{large}{event}"));
	let ends: Vec<String> = (1..=28)
		.map(|day| format!("202702{day:02}T000000Z"))
		.collect();
	let ranges: Vec<(&str, &str)> = ends.iter().map(|end| (JANUARY.0, end.as_str())).collect();
	assert_eq!(
		query(&ics, &ranges, MAX_QUERY_WORK),
		Err(TooMuchWork::Budget)
	);
	assert!(retained::most() < UPLOAD, "{}", retained::most());
}

/// `count` overrides of the series `u`, each changing the occurrences from one
/// day of 2028 or later on.
fn overrides(count: usize) -> String {
	let mut out = String::new();
	for n in 0..count {
		let (year, month, day) = (2028 + n / 336, 1 + n / 28 % 12, 1 + n % 28);
		let at = format!("{year}{month:02}{day:02}T100000Z");
		write!(
			out,
			"BEGIN:VEVENT\r\nUID:u\r\nRECURRENCE-ID;RANGE=THISANDFUTURE:{at}\r\nDTSTART:{at}\r\nEND:VEVENT\r\n"
		)
		.expect("write");
	}
	out
}

#[test]
fn the_series_many_overrides_follow_is_expanded_once() {
	let master = vevent("DTSTART:20270105T100000Z\r\nDURATION:PT1H\r\nRRULE:FREQ=DAILY\r\n");
	let ics = calendar(&format!("{master}{}", overrides(10_000)));
	assert!(busy(&ics, 50_000).is_ok());
	// Before the series starts: every override asks it, and none is inside.
	let before = ("20200101T000000Z", "20200201T000000Z");
	assert_eq!(query(&ics, &[before], MAX_QUERY_WORK), Ok(false));
}

#[test]
fn a_huge_rule_that_many_overrides_follow_is_not_parsed_for_each() {
	let days = "MO,".repeat(800_000);
	let master = vevent(&format!(
		"DTSTART:20270105T100000Z\r\nRRULE:FREQ=WEEKLY;BYDAY={days}MO\r\n"
	));
	let ics = calendar(&format!("{master}{}", overrides(10_000)));
	assert_eq!(busy(&ics, 50_000), Err(BusyError::Unsupported));
	let later = ("20270601T000000Z", "20270701T000000Z");
	assert_eq!(
		query(&ics, &[later], MAX_QUERY_WORK),
		Err(TooMuchWork::Budget)
	);
}

#[test]
fn many_series_and_many_overrides_of_one_uid_run_out_of_work() {
	let master = vevent("DTSTART:20270105T100000Z\r\nRRULE:FREQ=DAILY\r\n");
	let ics = calendar(&format!("{}{}", master.repeat(5_000), overrides(5_000)));
	assert_eq!(busy(&ics, 50_000), Err(BusyError::TooMuchWork));
	let before = ("20200101T000000Z", "20200201T000000Z");
	assert_eq!(
		query(&ics, &[before], MAX_QUERY_WORK),
		Err(TooMuchWork::Budget)
	);
}
