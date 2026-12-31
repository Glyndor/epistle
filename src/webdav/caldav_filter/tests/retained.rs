//! What a `calendar-query` keeps from one object to the next.

use std::sync::Arc;

use super::{CalendarQueryFilter, CompFilter, TimeRange};
use crate::webdav::caldav_filter::{MAX_QUERY_WORK, Search, search};
use crate::webdav::rrule::parse_datetime;
use crate::webdav::tz::retained;

/// The bytes of padding in each zone definition.
const PAD: usize = 10_000;

/// An object with a zone of its own, unlike that of any other `n`.
fn object(n: usize) -> String {
	let pad = "x".repeat(PAD);
	format!(
		"BEGIN:VCALENDAR\r\nVERSION:2.0\r\n\
		BEGIN:VTIMEZONE\r\nTZID:Test/{n}\r\nX-PAD:{pad}\r\nBEGIN:STANDARD\r\n\
		DTSTART:19700101T000000\r\nTZOFFSETFROM:-0500\r\nTZOFFSETTO:-0500\r\n\
		END:STANDARD\r\nEND:VTIMEZONE\r\n\
		BEGIN:VEVENT\r\nUID:e\r\nDTSTART;TZID=Test/{n}:20270301T080000\r\n\
		DURATION:PT1H\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	)
}

#[test]
fn the_zones_of_many_objects_are_not_all_kept() {
	let filter = CalendarQueryFilter {
		components: vec![CompFilter {
			name: "VEVENT".to_string(),
			time_range: Some(TimeRange {
				start: parse_datetime("20270227T000000Z").expect("datetime"),
				end: parse_datetime("20270310T000000Z").expect("datetime"),
			}),
			..CompFilter::default()
		}],
	};
	let request = Search::new(filter, Arc::default());
	let mut left = MAX_QUERY_WORK;
	for n in 0..20 {
		assert_eq!(search(&request, &object(n), &mut left), Ok(true));
	}
	let most = retained::most();
	assert!((PAD..2 * PAD).contains(&most), "{most}");
}
