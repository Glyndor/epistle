//! Where the occurrences of an event start.

use super::{AHEAD, DAY, Event, LATE, window};
use crate::webdav::rrule;

/// The steps one event's recurrence may take in a scan. A rule with `COUNT`
/// that selects days is walked from its first period, so this bounds how old
/// such a series may be.
const WALK: usize = rrule::DEFAULT_BUDGET;

/// The start of each occurrence of `event` that matters at `now`, as instant
/// and wall-clock time. The flag is `true` when some are missing: the rule
/// repeats more often than daily or does not read, or the walk ran out of steps.
/// The steps are taken from `left`, what the account has left in this scan.
pub(super) fn occurrences(event: &Event, now: i64, left: &mut usize) -> (Vec<(i64, i64)>, bool) {
	let rule = event.rrule.as_deref().and_then(rrule::parse_rule);
	let (starts, short) = match rule {
		None => (vec![(event.start, event.wall)], event.rrule.is_some()),
		// The recurrence runs on wall-clock time, so a daily event keeps its
		// local time across a change of offset; each time is then moved into
		// its zone.
		Some(mut rule) => {
			// An `UNTIL` in UTC is moved to the wall clock of the zone, as the
			// series of the calendar view are, before the expansion.
			if let (Some(zone), Some(text)) = (&event.zone, event.rrule.as_deref()) {
				let until = rule.until.or_else(|| rrule::until_of(text));
				rule.until = crate::webdav::series::local_until(text, until, false, zone);
			}
			let allowed = WALK.min(*left);
			let mut walk = allowed;
			let (walls, short) = rrule::expand_shared(
				event.wall,
				Some(&rule),
				now - LATE - DAY - window::lag(event),
				now + AHEAD.max(window::lead(event)) + DAY,
				&mut walk,
			);
			// A walk stops before a period it cannot pay for and leaves the rest,
			// so a series cut short by what the account had left spends it all.
			*left = if short && allowed < WALK {
				0
			} else {
				*left - (allowed - walk)
			};
			let starts = walls
				.into_iter()
				.map(|wall| match &event.zone {
					Some(zone) => (zone.to_utc(wall).0, wall),
					None => (wall, wall),
				})
				.collect();
			(starts, short)
		}
	};
	let starts = starts
		.into_iter()
		.filter(|(start, _)| !event.exdates.contains(start))
		.collect();
	(starts, short)
}

#[cfg(test)]
mod tests {
	use super::super::parse;
	use super::occurrences;
	use crate::webdav::rrule;

	/// Whether occurrences are missing from an event begun at `start` with `rule`.
	fn short(start: &str, rule: &str) -> bool {
		let ics = format!(
			"BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:u\r\nDTSTART:{start}\r\n\
			 RRULE:{rule}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
		);
		let now = rrule::parse_datetime("20300101T100000Z").expect("a UTC time");
		let floating = std::sync::Arc::new(crate::webdav::tz::Zone::Utc);
		let parsed = parse(&[ics], &floating, now);
		occurrences(&parsed[0][0], now, &mut { usize::MAX }).1
	}

	#[test]
	fn a_recurrence_that_cannot_be_followed_is_told() {
		let start = "20000101T100000Z";
		assert!(short(start, "FREQ=MINUTELY"));
		assert!(short(start, "FREQ=HOURLY;INTERVAL=2"));
		assert!(!short(start, "FREQ=DAILY"));
		assert!(!short(start, "FREQ=MONTHLY;BYDAY=1TU;COUNT=600"));
		// More periods since 1600 than the walk has steps for.
		assert!(short(
			"16000101T100000Z",
			"FREQ=MONTHLY;BYDAY=1TU;COUNT=9000"
		));
	}
}
