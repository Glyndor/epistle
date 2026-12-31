#[cfg(unix)]
mod stored;

use super::{is_zone_name, posix};
use crate::webdav::rrule::parse_datetime;

fn at(value: &str) -> i64 {
	parse_datetime(value).expect("datetime")
}

#[test]
fn a_footer_rule_gives_both_offsets_of_a_year() {
	let north = posix::parse("CET-1CEST,M3.5.0,M10.5.0/3").expect("rule");
	assert_eq!(north.offset_at(at("20270328T005959Z")), 3600);
	assert_eq!(north.offset_at(at("20270328T010000Z")), 7200);
	assert_eq!(north.offset_at(at("20271031T010000Z")), 3600);
	let south = posix::parse("AEST-10AEDT,M10.1.0,M4.1.0/3").expect("rule");
	assert_eq!(south.offset_at(at("20270115T000000Z")), 39_600);
	assert_eq!(south.offset_at(at("20270615T000000Z")), 36_000);
}

#[test]
fn an_identifier_cannot_leave_the_database() {
	for name in [
		"../etc/passwd",
		"/etc/localtime",
		"Europe/../..",
		".hidden",
		"",
	] {
		assert!(!is_zone_name(name), "{name}");
	}
	assert!(is_zone_name("America/Argentina/Buenos_Aires"));
	assert!(is_zone_name("Etc/GMT+5"));
}

#[cfg(unix)]
#[test]
fn a_calendar_without_a_zone_of_its_own_takes_the_servers() {
	use super::{Zone, floating_or, is_known};
	use std::path::Path;

	let none = Path::new("/nonexistent");
	let zone = floating_or(none, none, "America/Bogota", (0, 1));
	assert_eq!(
		zone.to_utc(at("20270301T080000Z")).0,
		at("20270301T130000Z")
	);
	assert!(matches!(*floating_or(none, none, "", (0, 1)), Zone::Utc));
	assert!(is_known("Europe/Madrid"));
	assert!(!is_known("Nowhere/Atlantis"));
}

#[test]
fn an_observance_with_a_minute_past_fifty_nine_is_refused() {
	let block = "BEGIN:DAYLIGHT\nDTSTART:20270328T020000\nTZOFFSETFROM:+0100\nTZOFFSETTO:+0060\nEND:DAYLIGHT\n";
	let mut left = 1_000;
	assert!(matches!(
		super::vtimezone::build(block, (0, 1), &mut left),
		Ok(None)
	));
}

/// The changes of offset of `block` over July of 2027, paid for from `left`.
fn july_of_2027(block: &str, mut left: usize) -> Result<Option<super::Offsets>, super::Stop> {
	let span = (at("20270701T000000Z"), at("20270801T000000Z"));
	super::vtimezone::build(block, span, &mut left)
}

#[test]
fn sparse_observances_keep_the_preceding_transition() {
	let block = "BEGIN:DAYLIGHT\nDTSTART:20000301T020000\nTZOFFSETFROM:+0100\nTZOFFSETTO:+0200\n\
	RRULE:FREQ=YEARLY;INTERVAL=5\nEND:DAYLIGHT\n\
	BEGIN:STANDARD\nDTSTART:20021001T030000\nTZOFFSETFROM:+0200\nTZOFFSETTO:+0100\n\
	RRULE:FREQ=YEARLY;INTERVAL=5\nEND:STANDARD\n";
	let offsets = july_of_2027(block, 1_000).expect("work").expect("zone");
	assert_eq!(
		super::Zone::Offsets(offsets)
			.to_utc(at("20270701T080000"))
			.0,
		at("20270701T060000Z")
	);
	assert!(matches!(
		july_of_2027(block, 6),
		Err(super::Stop::TooMuchWork)
	));
}

/// The UTC instant of 08:00 on 1 July 2027 in the zone of `block`.
fn a_july_morning(block: &str) -> i64 {
	let offsets = july_of_2027(block, super::FLOATING_WORK)
		.expect("work")
		.expect("zone");
	super::Zone::Offsets(offsets)
		.to_utc(at("20270701T080000"))
		.0
}

#[test]
fn each_observance_is_searched_back_to_its_own_last_transition() {
	// The yearly one ended in 2015, which is found at once; the one every ten
	// years last came in 2021 and is the one in force.
	let block = "BEGIN:STANDARD\nDTSTART:20001001T030000\nTZOFFSETFROM:+0200\nTZOFFSETTO:+0100\n\
	RRULE:FREQ=YEARLY;UNTIL=20151231T000000Z\nEND:STANDARD\n\
	BEGIN:DAYLIGHT\nDTSTART:20010301T020000\nTZOFFSETFROM:+0100\nTZOFFSETTO:+0200\n\
	RRULE:FREQ=YEARLY;INTERVAL=10\nEND:DAYLIGHT\n";
	assert_eq!(a_july_morning(block), at("20270701T060000Z"));
}

#[test]
fn a_rule_that_ended_long_ago_still_gives_its_last_transition() {
	for end in ["UNTIL=19851231T000000Z", "COUNT=6"] {
		let block = format!(
			"BEGIN:STANDARD\nDTSTART:19791001T030000\nTZOFFSETFROM:+0200\nTZOFFSETTO:+0100\n\
			END:STANDARD\nBEGIN:DAYLIGHT\nDTSTART:19800301T020000\nTZOFFSETFROM:+0100\n\
			TZOFFSETTO:+0200\nRRULE:FREQ=YEARLY;{end}\nEND:DAYLIGHT\n"
		);
		assert_eq!(a_july_morning(&block), at("20270701T060000Z"), "{end}");
	}
}

#[test]
fn a_zone_that_starts_in_1601_is_read_within_the_floating_allowance() {
	// What Outlook and Exchange write.
	let block = "BEGIN:STANDARD\nDTSTART:16011028T030000\nTZOFFSETFROM:+0200\nTZOFFSETTO:+0100\n\
	RRULE:FREQ=YEARLY;BYDAY=-1SU;BYMONTH=10\nEND:STANDARD\n\
	BEGIN:DAYLIGHT\nDTSTART:16010325T020000\nTZOFFSETFROM:+0100\nTZOFFSETTO:+0200\n\
	RRULE:FREQ=YEARLY;BYDAY=-1SU;BYMONTH=3\nEND:DAYLIGHT\n";
	// A few years of each rule are read, not the four centuries before them.
	let mut left = super::FLOATING_WORK;
	let span = (at("20270701T000000Z"), at("20270801T000000Z"));
	let offsets = super::vtimezone::build(block, span, &mut left)
		.expect("work")
		.expect("zone");
	assert!(super::FLOATING_WORK - left < 2_000, "{left}");
	assert_eq!(
		super::Zone::Offsets(offsets)
			.to_utc(at("20270701T080000"))
			.0,
		at("20270701T060000Z")
	);
}

#[test]
fn a_footer_day_of_the_year_skips_the_29th_of_february() {
	let zone = posix::parse("AAA-1BBB,J60,J300").expect("rule");
	// `J60` is 1 March in a leap year too.
	assert_eq!(zone.offset_at(at("20280229T120000Z")), 3600);
	assert_eq!(zone.offset_at(at("20280301T005959Z")), 3600);
	assert_eq!(zone.offset_at(at("20280301T010000Z")), 7200);
}

/// A log writer that says it was entered and stays in the write until released.
struct Paused(
	std::sync::mpsc::Sender<()>,
	std::sync::Arc<std::sync::Mutex<std::sync::mpsc::Receiver<()>>>,
);

impl std::io::Write for Paused {
	fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
		let _ = self.0.send(());
		let _ = self.1.lock().expect("release").recv();
		Ok(bytes.len())
	}

	fn flush(&mut self) -> std::io::Result<()> {
		Ok(())
	}
}

#[test]
fn an_unknown_zone_is_logged_without_holding_up_the_others() {
	use std::sync::{Arc, Mutex, PoisonError, mpsc};
	use std::time::Duration;

	super::REPORTED
		.lock()
		.unwrap_or_else(PoisonError::into_inner)
		.clear();
	let (entered, writing) = mpsc::channel();
	let (release, released) = mpsc::channel();
	let released = Arc::new(Mutex::new(released));
	let logger = std::thread::spawn(move || {
		let subscriber = tracing_subscriber::fmt()
			.with_writer(move || Paused(entered.clone(), Arc::clone(&released)))
			.finish();
		tracing::subscriber::with_default(subscriber, || super::report_unknown("Paused/Writer"));
	});
	writing
		.recv_timeout(Duration::from_secs(10))
		.expect("the warning is being written");
	let (done, finished) = mpsc::channel();
	let other = std::thread::spawn(move || {
		super::report_unknown("Paused/Writer");
		let _ = done.send(());
	});
	let completed = finished.recv_timeout(Duration::from_secs(10));
	drop(release);
	logger.join().expect("logger");
	other.join().expect("other");
	completed.expect("not held up by the warning being written");
}
