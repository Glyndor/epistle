use super::*;

const DATE: &str = "Wed, 17 Jun 2026 14:30:05 +0000";

#[test]
fn extracts_each_part() {
	assert_eq!(extract_part(DATE, "year", None).as_deref(), Some("2026"));
	assert_eq!(extract_part(DATE, "month", None).as_deref(), Some("06"));
	assert_eq!(extract_part(DATE, "day", None).as_deref(), Some("17"));
	assert_eq!(extract_part(DATE, "hour", None).as_deref(), Some("14"));
	assert_eq!(extract_part(DATE, "minute", None).as_deref(), Some("30"));
	assert_eq!(extract_part(DATE, "second", None).as_deref(), Some("05"));
	assert_eq!(
		extract_part(DATE, "date", None).as_deref(),
		Some("2026-06-17")
	);
	assert_eq!(
		extract_part(DATE, "time", None).as_deref(),
		Some("14:30:05")
	);
}

#[test]
fn handles_missing_weekday_and_seconds() {
	assert_eq!(
		extract_part("1 Jan 2000 00:00", "date", None).as_deref(),
		Some("2000-01-01")
	);
}

#[test]
fn rejects_garbage_and_unknown_parts() {
	assert!(extract_part("not a date", "year", None).is_none());
	assert!(extract_part(DATE, "weekend", None).is_none());
}

#[test]
fn unix_components_match_known_timestamp() {
	// 1781724605 = 2026-06-17 19:30:05 UTC.
	let ts = 1_781_724_605;
	assert_eq!(
		extract_part_from_unix(ts, "date", None).as_deref(),
		Some("2026-06-17")
	);
	assert_eq!(
		extract_part_from_unix(ts, "time", None).as_deref(),
		Some("19:30:05")
	);
	assert_eq!(
		extract_part_from_unix(ts, "year", None).as_deref(),
		Some("2026")
	);
	// Epoch.
	assert_eq!(
		extract_part_from_unix(0, "date", None).as_deref(),
		Some("1970-01-01")
	);
}

/// Tue 19 Dec 2006 13:45:09 at -0800, which is 21:45:09 UTC.
const PACIFIC: &str = "Tue, 19 Dec 2006 13:45:09 -0800";

#[test]
fn std11_iso8601_and_zone_keep_the_written_zone() {
	assert_eq!(
		extract_part(PACIFIC, "std11", None).as_deref(),
		Some("Tue, 19 Dec 2006 13:45:09 -0800")
	);
	assert_eq!(
		extract_part(PACIFIC, "iso8601", None).as_deref(),
		Some("2006-12-19T13:45:09-08:00")
	);
	assert_eq!(
		extract_part(PACIFIC, "zone", None).as_deref(),
		Some("-0800")
	);
	assert_eq!(
		extract_part(DATE, "iso8601", None).as_deref(),
		Some("2026-06-17T14:30:05Z"),
		"a zero offset is Z"
	);
}

#[test]
fn julian_and_weekday_of_a_fixed_date() {
	// 2006-12-19 is Modified Julian Day 54088 and a Tuesday.
	assert_eq!(
		extract_part(PACIFIC, "julian", None).as_deref(),
		Some("54088")
	);
	assert_eq!(extract_part(PACIFIC, "weekday", None).as_deref(), Some("2"));
	// The Modified Julian Day counts from 1858-11-17, which is day 0.
	assert_eq!(
		extract_part("Wed, 17 Nov 1858 00:00:00 +0000", "julian", None).as_deref(),
		Some("0")
	);
	assert_eq!(
		extract_part("Thu, 1 Jan 1970 00:00:00 +0000", "weekday", None).as_deref(),
		Some("4")
	);
}

#[test]
fn a_zone_changes_the_day_the_julian_day_and_the_weekday() {
	// 23:30 at -0800 on Tuesday is 07:30 on Wednesday UTC.
	let late = "Tue, 19 Dec 2006 23:30:00 -0800";
	assert_eq!(
		extract_part(late, "date", None).as_deref(),
		Some("2006-12-19")
	);
	assert_eq!(extract_part(late, "julian", None).as_deref(), Some("54088"));
	assert_eq!(extract_part(late, "weekday", None).as_deref(), Some("2"));
	assert_eq!(
		extract_part(late, "date", Some(0)).as_deref(),
		Some("2006-12-20")
	);
	assert_eq!(
		extract_part(late, "julian", Some(0)).as_deref(),
		Some("54089")
	);
	assert_eq!(extract_part(late, "weekday", Some(0)).as_deref(), Some("3"));
	assert_eq!(
		extract_part(late, "iso8601", Some(0)).as_deref(),
		Some("2006-12-20T07:30:00Z")
	);
}

#[test]
fn a_positive_offset_with_minutes_is_read_and_shifted() {
	// 03:15:09 at +0530 is 21:45:09 UTC on the day before.
	let india = "Wed, 20 Dec 2006 03:15:09 +0530";
	assert_eq!(extract_part(india, "zone", None).as_deref(), Some("+0530"));
	assert_eq!(
		extract_part(india, "std11", None).as_deref(),
		Some("Wed, 20 Dec 2006 03:15:09 +0530")
	);
	assert_eq!(
		extract_part(india, "iso8601", None).as_deref(),
		Some("2006-12-20T03:15:09+05:30")
	);
	assert_eq!(
		extract_part(india, "date", Some(0)).as_deref(),
		Some("2006-12-19")
	);
	assert_eq!(
		extract_part(india, "time", Some(0)).as_deref(),
		Some("21:45:09")
	);
	assert_eq!(
		extract_part(india, "zone", Some(0)).as_deref(),
		Some("+0000")
	);
	// The same instant at -0800.
	assert_eq!(
		extract_part(india, "iso8601", Some(-480)).as_deref(),
		Some("2006-12-19T13:45:09-08:00")
	);
}

#[test]
fn a_named_zone_of_the_header_is_its_offset() {
	assert_eq!(
		extract_part("Tue, 19 Dec 2006 13:45:09 PST", "zone", None).as_deref(),
		Some("-0800")
	);
}

#[test]
fn the_clock_is_utc_unless_a_zone_is_named() {
	// 1166535909 = 2006-12-19 13:45:09 UTC, a Tuesday.
	let now = 1_166_535_909;
	assert_eq!(
		extract_part_from_unix(now, "julian", None).as_deref(),
		Some("54088")
	);
	assert_eq!(
		extract_part_from_unix(now, "weekday", None).as_deref(),
		Some("2")
	);
	assert_eq!(
		extract_part_from_unix(now, "zone", None).as_deref(),
		Some("+0000")
	);
	assert_eq!(
		extract_part_from_unix(now, "std11", None).as_deref(),
		Some("Tue, 19 Dec 2006 13:45:09 +0000")
	);
	assert_eq!(
		extract_part_from_unix(now, "time", Some(-480)).as_deref(),
		Some("05:45:09")
	);
}

#[test]
fn offsets_are_read_in_the_zone_form_only() {
	assert_eq!(signed_offset("+0530"), Some(330));
	assert_eq!(signed_offset("-0800"), Some(-480));
	assert_eq!(signed_offset("+0000"), Some(0));
	assert_eq!(signed_offset("+2400"), None);
	assert_eq!(signed_offset("0530"), None);
	assert_eq!(signed_offset("+05:30"), None);
	assert_eq!(signed_offset("Europe/Madrid"), None);
}

#[test]
fn the_part_names_the_interpreter_renders_are_the_rfc_ones() {
	for part in [
		"year", "month", "day", "date", "julian", "hour", "minute", "second", "time", "iso8601",
		"std11", "zone", "weekday",
	] {
		assert!(is_part(part), "{part}");
	}
	assert!(!is_part("bogus"));
}

#[test]
fn a_header_without_seconds_reads_its_zone_and_its_utc_date() {
	// 00:00 at +0100 on 1 Jan 2000 is 23:00 on 31 Dec 1999 in UTC.
	let value = "1 Jan 2000 00:00 +0100";
	assert_eq!(extract_part(value, "zone", None).as_deref(), Some("+0100"));
	assert_eq!(
		extract_part(value, "date", Some(0)).as_deref(),
		Some("1999-12-31")
	);
}
