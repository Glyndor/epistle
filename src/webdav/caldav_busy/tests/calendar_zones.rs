//! Which zone a time is read in when the calendar, the account and the event
//! each may name one, and what a tentative series reports.

use super::base::*;
use super::zones::{component, periods};
use super::{BusyError, Limits, free_busy_within};
use std::path::{Path, PathBuf};

/// A calendar time zone that only names a zone of the host's database.
fn zone(tzid: &str) -> String {
	format!("BEGIN:VTIMEZONE\r\nTZID:{tzid}\r\nEND:VTIMEZONE\r\n")
}

/// One event at 08:00 on 1 March with no zone of its own.
fn floating_event() -> String {
	component("f", &["DTSTART:20270301T080000", "DURATION:PT1H"])
}

async fn march(calendars: &[PathBuf], account: &Path) -> Vec<(i64, i64)> {
	let limits = Limits {
		items: 10_000,
		..small()
	};
	let (from, to) = (dt("20270227T000000Z"), dt("20270310T000000Z"));
	let answer = free_busy_within(calendars, account, from, to, limits)
		.await
		.expect("answered");
	let mut busy = answer.busy;
	busy.sort_unstable();
	busy
}

#[cfg(unix)]
#[tokio::test]
async fn the_calendars_zone_moves_neither_a_zoned_event_nor_a_utc_one() {
	let text = component(
		"m",
		&[
			"DTSTART;TZID=Europe/Madrid:20270302T080000",
			"DURATION:PT1H",
		],
	) + &component("u", &["DTSTART:20270303T080000Z", "DURATION:PT1H"])
		+ &floating_event();
	let dir = calendar_with(&[("a.ics", text)]);
	std::fs::write(
		dir.path().join(".calendar-timezone"),
		zone("America/Bogota"),
	)
	.expect("write");
	assert_eq!(
		march(&[dir.path().to_path_buf()], dir.path()).await,
		periods(&[
			// The floating event shows the calendar's zone is in force.
			("20270301T130000Z", "20270301T140000Z"),
			("20270302T070000Z", "20270302T080000Z"),
			("20270303T080000Z", "20270303T090000Z"),
		])
	);
}

#[cfg(unix)]
#[tokio::test]
async fn each_calendar_of_one_call_is_read_in_its_own_zone_or_the_accounts() {
	let account = tempfile::tempdir().expect("tempdir");
	let own = account.path().join("own");
	let plain = account.path().join("plain");
	for calendar in [&own, &plain] {
		std::fs::create_dir(calendar).expect("dir");
		std::fs::write(calendar.join("a.ics"), floating_event()).expect("write");
	}
	std::fs::write(own.join(".calendar-timezone"), zone("Asia/Tokyo")).expect("write");
	std::fs::write(
		account.path().join(".calendar-timezone"),
		zone("America/Bogota"),
	)
	.expect("write");
	assert_eq!(
		march(&[own, plain], account.path()).await,
		periods(&[
			("20270228T230000Z", "20270301T000000Z"),
			("20270301T130000Z", "20270301T140000Z"),
		])
	);
}

#[cfg(unix)]
#[tokio::test]
async fn a_calendar_time_zone_that_is_a_symbolic_link_is_ignored() {
	let elsewhere = tempfile::tempdir().expect("tempdir");
	let target = elsewhere.path().join("zone.ics");
	std::fs::write(&target, zone("America/Bogota")).expect("write");
	let dir = calendar_with(&[("a.ics", floating_event())]);
	std::os::unix::fs::symlink(&target, dir.path().join(".calendar-timezone")).expect("link");
	assert_eq!(
		march(&[dir.path().to_path_buf()], dir.path()).await,
		periods(&[("20270301T080000Z", "20270301T090000Z")])
	);
}

#[tokio::test]
async fn an_override_without_a_status_is_busy_in_a_tentative_series() {
	let text = component(
		"s",
		&[
			"DTSTART:20270301T100000Z",
			"DTEND:20270301T110000Z",
			"RRULE:FREQ=DAILY;COUNT=3",
			"STATUS:TENTATIVE",
		],
	) + &component(
		"s",
		&[
			"RECURRENCE-ID:20270302T100000Z",
			"DTSTART:20270302T100000Z",
			"DTEND:20270302T110000Z",
		],
	);
	let dir = calendar_with(&[("a.ics", text)]);
	let answer = free_busy_within(
		&[dir.path().to_path_buf()],
		dir.path(),
		dt("20270301T000000Z"),
		dt("20270310T000000Z"),
		Limits {
			items: 10_000,
			..small()
		},
	)
	.await
	.expect("answered");
	assert_eq!(
		answer.busy,
		periods(&[("20270302T100000Z", "20270302T110000Z")])
	);
	assert_eq!(
		answer.tentative,
		periods(&[
			("20270301T100000Z", "20270301T110000Z"),
			("20270303T100000Z", "20270303T110000Z"),
		])
	);
}

#[tokio::test]
async fn tentative_periods_count_against_the_cap() {
	let text: String = ["10", "12", "14"]
		.iter()
		.map(|hour| {
			let start = format!("DTSTART:20270301T{hour}0000Z");
			component(hour, &[&start, "DURATION:PT1H", "STATUS:TENTATIVE"])
		})
		.collect();
	let dir = calendar_with(&[("a.ics", text)]);
	let answer = free_busy_within(
		&[dir.path().to_path_buf()],
		dir.path(),
		dt("20270301T000000Z"),
		dt("20270302T000000Z"),
		Limits {
			periods: 2,
			..small()
		},
	)
	.await;
	assert_eq!(answer, Err(BusyError::TooMuchWork));
}

#[cfg(unix)]
#[tokio::test]
async fn a_desktop_name_without_a_definition_is_read_as_new_york() {
	// Winter and summer, five and four hours behind UTC.
	for (day, hour) in [("20270301", "13"), ("20270701", "12")] {
		let start = format!("DTSTART;TZID=Eastern Standard Time:{day}T080000");
		let dir = calendar_with(&[("a.ics", component("e", &[&start, "DURATION:PT1H"]))]);
		let found = scan_roomy(&dir, &format!("{day}T000000Z"), &format!("{day}T230000Z")).await;
		let from = dt(&format!("{day}T{hour}0000Z"));
		assert_eq!(found, Ok(vec![(from, from + 3600)]), "{day}");
	}
}
