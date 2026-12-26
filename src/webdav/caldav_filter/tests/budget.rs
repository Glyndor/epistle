use super::{CalendarQueryFilter, CompFilter, PropFilter, TextMatch};
use crate::webdav::caldav_filter::{MAX_QUERY_WORK, TooMuchWork, matches_within, parse};

/// A `calendar-query` body whose `VCALENDAR` holds the comp-filters `inner`.
fn body_with(inner: &str) -> String {
	format!(
		"<C:calendar-query xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\">\
		<C:filter><C:comp-filter name=\"VCALENDAR\">{inner}</C:comp-filter></C:filter>\
		</C:calendar-query>"
	)
}

/// A `prop-filter` on `name` that only asks whether the property is absent.
fn absent(name: &str) -> PropFilter {
	PropFilter {
		name: name.to_string(),
		text_match: None,
		is_not_defined: true,
	}
}

#[test]
fn a_prop_filter_scan_is_charged_for_every_property_it_reads() {
	// One component of 99999 property lines (the object holds 100000 with its
	// VERSION, the most it may hold), and 1000 prop-filters that each read all
	// of them: the search cannot finish within its bound.
	let mut ics = String::from("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\n");
	for _ in 0..99_999 {
		ics.push_str("X-P:v\r\n");
	}
	ics.push_str("END:VEVENT\r\nEND:VCALENDAR\r\n");
	let filter = CalendarQueryFilter {
		components: vec![CompFilter {
			name: "VEVENT".to_string(),
			prop_filters: (0..1000).map(|_| absent("X-NONE")).collect(),
			..CompFilter::default()
		}],
	};
	let mut left = MAX_QUERY_WORK;
	assert_eq!(
		matches_within(&filter, &ics, &mut left),
		Err(TooMuchWork::Budget)
	);
}

#[test]
fn a_comp_filter_scan_is_charged_for_every_component_it_reads() {
	// More top-level components than the budget, none of them the one the
	// comp-filter names: finding that out still costs a visit to each.
	let mut ics = String::from("BEGIN:VCALENDAR\r\nVERSION:2.0\r\n");
	for _ in 0..=MAX_QUERY_WORK {
		ics.push_str("BEGIN:X-TINY\r\nEND:X-TINY\r\n");
	}
	ics.push_str("END:VCALENDAR\r\n");
	let filter = CalendarQueryFilter {
		components: vec![CompFilter {
			name: "VEVENT".to_string(),
			is_not_defined: true,
			..CompFilter::default()
		}],
	};
	let mut left = MAX_QUERY_WORK;
	assert_eq!(
		matches_within(&filter, &ics, &mut left),
		Err(TooMuchWork::Budget)
	);
}

#[test]
fn a_long_needle_is_charged_each_time_it_is_folded() {
	// A 60 KB needle is lowercased for every event it is tried on, including
	// events without the property: a thousand of them cost more than the budget.
	let mut ics = String::from("BEGIN:VCALENDAR\r\nVERSION:2.0\r\n");
	for _ in 0..1000 {
		ics.push_str("BEGIN:VEVENT\r\nEND:VEVENT\r\n");
	}
	ics.push_str("END:VCALENDAR\r\n");
	let filter = CalendarQueryFilter {
		components: vec![CompFilter {
			name: "VEVENT".to_string(),
			prop_filters: vec![PropFilter {
				name: "SUMMARY".to_string(),
				text_match: Some(TextMatch {
					text: "a".repeat(60_000),
					match_type: "contains".to_string(),
					collation: "i;unicode-casemap".to_string(),
					negate_condition: false,
				}),
				is_not_defined: false,
			}],
			..CompFilter::default()
		}],
	};
	let mut left = MAX_QUERY_WORK;
	assert_eq!(
		matches_within(&filter, &ics, &mut left),
		Err(TooMuchWork::Budget)
	);
}

#[test]
fn a_filter_names_at_most_32_components_and_64_properties() {
	let comp = |n: usize| "<C:comp-filter name=\"VEVENT\"/>".repeat(n);
	assert!(parse(&body_with(&comp(32))).is_ok());
	assert!(parse(&body_with(&comp(33))).is_err());
	let prop = |n: usize| {
		format!(
			"<C:comp-filter name=\"VEVENT\">{}</C:comp-filter>",
			"<C:prop-filter name=\"SUMMARY\"/>".repeat(n)
		)
	};
	assert!(parse(&body_with(&prop(64))).is_ok());
	assert!(parse(&body_with(&prop(65))).is_err());
}
