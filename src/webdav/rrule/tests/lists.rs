use super::{ByDay, DEFAULT_BUDGET, expand_bounded, parse_datetime, parse_rule};

/// A UTC datetime helper for the tests, panicking on a bad literal.
fn dt(value: &str) -> i64 {
	parse_datetime(value).expect("valid datetime")
}

/// Every `BYDAY` entry the standard allows: each weekday with no ordinal and
/// with each ordinal from 1 to 53 and from -1 to -53, 749 entries in all.
fn every_by_day() -> String {
	let mut entries = Vec::new();
	for ordinal in std::iter::once(None).chain((1..=53).flat_map(|n: i32| [Some(n), Some(-n)])) {
		for day in ["MO", "TU", "WE", "TH", "FR", "SA", "SU"] {
			let prefix = ordinal.map_or(String::new(), |n| n.to_string());
			entries.push(format!("{prefix}{day}"));
		}
	}
	entries.join(",")
}

/// The `BYDAY` entries that select no day of any year: each weekday with the
/// ordinals 6 to 53 and -6 to -53, which no month of 31 days reaches. 672 in all.
fn never_selected_by_day() -> String {
	let mut entries = Vec::new();
	for ordinal in (6..=53).chain(-53..=-6) {
		for day in ["MO", "TU", "WE", "TH", "FR", "SA", "SU"] {
			entries.push(format!("{ordinal}{day}"));
		}
	}
	entries.join(",")
}

#[test]
fn a_repeated_entry_of_a_list_selects_nothing_new() {
	// Three copies of one entry in each list: each list is the set of that
	// entry, and the lists are within the standard, so the rule is supported.
	let rule =
		parse_rule("FREQ=MONTHLY;BYMONTH=1,1,1;BYMONTHDAY=1,1,1;BYDAY=MO,MO,MO").expect("rule");
	assert_eq!(rule.by_month, vec![1]);
	assert_eq!(rule.by_month_day, vec![1]);
	assert_eq!(
		rule.by_day,
		vec![ByDay {
			ordinal: None,
			weekday: 0
		}]
	);
	assert!(!rule.unsupported);
}

#[test]
fn a_list_longer_than_the_standard_allows_is_unsupported_and_kept_as_a_set() {
	// One hundred thousand copies of one entry in each list: each list is the
	// set of that entry, but the lists are longer than the standard allows, so
	// the rule is flagged.
	let months = format!("{}1", "1,".repeat(100_000));
	let days = format!("{}1", "1,".repeat(100_000));
	let weekdays = format!("{}MO", "MO,".repeat(100_000));
	let rule = parse_rule(&format!(
		"FREQ=MONTHLY;BYMONTH={months};BYMONTHDAY={days};BYDAY={weekdays}"
	))
	.expect("rule");
	assert_eq!(rule.by_month, vec![1]);
	assert_eq!(rule.by_month_day, vec![1]);
	assert_eq!(
		rule.by_day,
		vec![ByDay {
			ordinal: None,
			weekday: 0
		}]
	);
	assert!(rule.unsupported);
}

#[test]
fn a_yearly_by_day_list_is_charged_for_the_months_it_scans() {
	// 672 entries that select no day of any year, over a century: each year
	// scans its twelve months against every entry, which the default budget
	// does not cover.
	let rule = parse_rule(&format!("FREQ=YEARLY;BYDAY={}", never_selected_by_day())).expect("rule");
	assert_eq!(rule.by_day.len(), 672);
	let start = dt("20260101T090000Z");
	let (found, exceeded) = expand_bounded(
		start,
		Some(&rule),
		start,
		dt("21260101T000000Z"),
		DEFAULT_BUDGET,
	);
	assert!(found.is_empty());
	assert!(exceeded, "a century of years fit the budget");
}

#[test]
fn a_yearly_by_day_without_by_month_is_flagged_and_applied_to_every_month() {
	// The weekday is flagged, because the standard reads it per month, yet it
	// is evaluated: 2026 has 52 Mondays, in every month of the year.
	let rule = parse_rule("FREQ=YEARLY;BYDAY=MO").expect("rule");
	assert!(rule.unsupported);
	let start = dt("20260101T090000Z");
	let (found, exceeded) = expand_bounded(
		start,
		Some(&rule),
		start,
		dt("20270101T000000Z"),
		DEFAULT_BUDGET,
	);
	assert!(!exceeded);
	assert_eq!(found.len(), 52);
}

#[test]
fn a_yearly_by_day_entry_fits_a_century_in_the_default_budget() {
	// One entry costs the twelve months of a year, which a century of years and
	// its occurrences do not exhaust.
	let rule = parse_rule("FREQ=YEARLY;BYDAY=MO").expect("rule");
	let start = dt("20260101T090000Z");
	let (found, exceeded) = expand_bounded(
		start,
		Some(&rule),
		start,
		dt("21260101T000000Z"),
		DEFAULT_BUDGET,
	);
	assert!(!found.is_empty());
	assert!(!exceeded, "a century of one weekday ran out of budget");
}

#[test]
fn the_longest_by_day_list_is_charged_for_every_period() {
	// A monthly rule with 749 weekday entries reads each of them on each of
	// the days of every month it walks, so a century of months does not fit
	// the default budget.
	let rule = parse_rule(&format!("FREQ=MONTHLY;BYDAY={}", every_by_day())).expect("rule");
	assert_eq!(rule.by_day.len(), 749);
	assert!(!rule.unsupported);
	let start = dt("20260101T090000Z");
	let (_, exceeded) = expand_bounded(
		start,
		Some(&rule),
		start,
		dt("21260101T000000Z"),
		DEFAULT_BUDGET,
	);
	assert!(exceeded, "a century of months fit the budget");
}

#[test]
fn a_month_day_list_of_the_standard_size_is_kept() {
	// Every day of the month, counted from its start and from its end: 62 entries.
	let days: Vec<String> = (1..=31)
		.map(|d: i32| d.to_string())
		.chain((1..=31).map(|d: i32| format!("-{d}")))
		.collect();
	let rule = parse_rule(&format!("FREQ=MONTHLY;BYMONTHDAY={}", days.join(","))).expect("rule");
	assert!(!rule.unsupported);
	assert_eq!(rule.by_month_day.len(), 62);
}

#[test]
fn a_month_list_of_the_standard_size_is_kept() {
	let rule = parse_rule("FREQ=YEARLY;BYMONTH=1,2,3,4,5,6,7,8,9,10,11,12").expect("rule");
	assert!(!rule.unsupported);
	assert_eq!(rule.by_month, (1..=12).collect::<Vec<u32>>());
}
