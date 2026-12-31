//! A filter with time ranges months apart reads each time with the offset in
//! force in its own range.

use super::*;

const OBJECT: &str = "BEGIN:VCALENDAR\r\n\
BEGIN:VTIMEZONE\r\nTZID:Custom/Zone\r\n\
BEGIN:STANDARD\r\nDTSTART:19701025T030000\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\n\
RRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU\r\nEND:STANDARD\r\n\
BEGIN:DAYLIGHT\r\nDTSTART:19700329T020000\r\nTZOFFSETFROM:+0100\r\nTZOFFSETTO:+0200\r\n\
RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU\r\nEND:DAYLIGHT\r\nEND:VTIMEZONE\r\n\
BEGIN:VEVENT\r\nUID:e\r\nDTSTART;TZID=Custom/Zone:20270301T090000\r\nEND:VEVENT\r\n\
BEGIN:VTODO\r\nUID:t\r\nDUE;TZID=Custom/Zone:20270601T120000\r\nEND:VTODO\r\n\
END:VCALENDAR\r\n";

/// An event of 1 March and a task due on 1 June before `until`.
fn both(until: &str) -> CalendarQueryFilter {
	let body = format!(
		"<C:calendar-query xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\">\
		<C:filter><C:comp-filter name=\"VCALENDAR\">\
		<C:comp-filter name=\"VEVENT\">\
		<C:time-range start=\"20270301T000000Z\" end=\"20270302T000000Z\"/></C:comp-filter>\
		<C:comp-filter name=\"VTODO\">\
		<C:time-range start=\"20270601T000000Z\" end=\"{until}\"/></C:comp-filter>\
		</C:comp-filter></C:filter></C:calendar-query>"
	);
	parse(&body).expect("filter")
}

#[test]
fn each_time_range_reads_the_offset_of_its_own_months() {
	// Noon on 1 June is 10:00 UTC there.
	assert!(matches(&both("20270601T103000Z"), OBJECT));
	assert!(!matches(&both("20270601T093000Z"), OBJECT));
}
