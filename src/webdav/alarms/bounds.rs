//! What a calendar object may make one scan hold, and the process keep.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Mutex;

use super::{Due, Event, PER_DAY};

/// The alarms of one event that are read; the ones after them are ignored.
pub(super) const MAX_ALARMS: usize = 20;

/// The octets of the longest `UID` an event with alarms may have: it is hashed
/// for every alarm that is due.
pub(super) const MAX_UID_OCTETS: usize = 1024;

/// The octets of the longest `TRIGGER` line that is read, for the same reason.
pub(super) const MAX_TRIGGER_OCTETS: usize = 256;

/// The octets of an event's summary that are kept, the mark of the cut
/// included.
pub(super) const MAX_SUMMARY_OCTETS: usize = 4096;

/// What is kept of `summary`: all of it, or its start followed by `…`.
pub(super) fn kept_summary(summary: &str) -> String {
	if summary.len() <= MAX_SUMMARY_OCTETS {
		return summary.to_string();
	}
	let end = summary.floor_char_boundary(MAX_SUMMARY_OCTETS - '…'.len_utf8());
	format!("{}…", &summary[..end])
}

/// The overridden occurrences one scan of an account keeps; the ones after them
/// are not applied to their series.
pub(super) const MAX_MOVED: usize = 100_000;

/// The unknown time zone identifiers kept to log each once. One met after the
/// table is full is not logged.
const MAX_UNKNOWN_ZONES: usize = 256;

/// The characters of an identifier that are kept.
const MAX_ZONE_CHARS: usize = 128;

/// The text the log shows of the unknown identifier `tzid`: cut, and escaped
/// since whoever wrote the event chose it.
pub(super) fn shown_zone(tzid: &str) -> String {
	let cut: String = tzid.chars().take(MAX_ZONE_CHARS).collect();
	cut.escape_debug().to_string()
}

static UNKNOWN_ZONES: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

/// Whether the unknown identifier `tzid` is to be logged.
pub(super) fn first_unknown_zone(tzid: &str) -> bool {
	UNKNOWN_ZONES
		.lock()
		.is_ok_and(|mut seen| remember(&mut seen, tzid))
}

fn remember(seen: &mut BTreeSet<String>, tzid: &str) -> bool {
	seen.len() < MAX_UNKNOWN_ZONES && seen.insert(tzid.chars().take(MAX_ZONE_CHARS).collect())
}

/// The entries each table of things logged once may hold.
const MAX_LOGGED: usize = 256;

/// The characters of a `UID` that are kept.
const MAX_UID_CHARS: usize = 128;

/// The events told today as having a recurrence that cannot be followed.
static SHORT_SERIES: Mutex<BTreeSet<(i64, String)>> = Mutex::new(BTreeSet::new());

/// Whether the event `uid` is to be logged on the day `day`.
pub(super) fn first_short_series(uid: &str, day: i64) -> bool {
	SHORT_SERIES
		.lock()
		.is_ok_and(|mut seen| remember_series(&mut seen, uid, day))
}

/// Entries of other days are dropped, so each day has room of its own.
fn remember_series(seen: &mut BTreeSet<(i64, String)>, uid: &str, day: i64) -> bool {
	seen.retain(|entry| entry.0 == day);
	seen.len() < MAX_LOGGED && seen.insert((day, uid.chars().take(MAX_UID_CHARS).collect()))
}

/// Whether the object `name`, which is not read, is to be logged on the day
/// `day`.
pub(super) fn first_unread_object(name: &str, day: i64) -> bool {
	static SEEN: Mutex<BTreeSet<(i64, String)>> = Mutex::new(BTreeSet::new());
	SEEN.lock()
		.is_ok_and(|mut seen| remember_series(&mut seen, name, day))
}

/// Take the alarms from `event` when its `UID` is too long, and tell once of
/// each event that has alarms left out for a length.
pub(super) fn drop_too_long(event: &mut Event) {
	static SEEN: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
	let long_uid = event.uid.len() > MAX_UID_OCTETS;
	let left_out = event.long_trigger || (long_uid && !event.alarms.is_empty());
	if long_uid {
		event.alarms.clear();
	}
	if left_out
		&& SEEN
			.lock()
			.is_ok_and(|mut seen| remember_logged(&mut seen, &event.uid))
	{
		let name: String = event.uid.chars().take(MAX_UID_CHARS).collect();
		tracing::warn!(
			uid = %name.escape_debug(),
			"an event's UID or an alarm's TRIGGER is too long: alarms are not sent"
		);
	}
}

fn remember_logged(seen: &mut BTreeSet<String>, name: &str) -> bool {
	seen.len() < MAX_LOGGED && seen.insert(name.chars().take(MAX_UID_CHARS).collect())
}

/// Whether the alarm `key` of `account`, whose email cannot be written, is to
/// be logged.
pub(super) fn first_unwritable(account: &str, key: &str) -> bool {
	static SEEN: Mutex<BTreeSet<(String, String)>> = Mutex::new(BTreeSet::new());
	SEEN.lock().is_ok_and(|mut seen| {
		seen.len() < MAX_LOGGED && seen.insert((account.to_string(), key.to_string()))
	})
}

/// Whether it is to be logged that `account` went over the limits of its
/// recurrences on `day`.
pub(super) fn first_out_of_work(account: &str, day: i64) -> bool {
	static SEEN: Mutex<BTreeSet<(i64, String)>> = Mutex::new(BTreeSet::new());
	SEEN.lock()
		.is_ok_and(|mut seen| remember_series(&mut seen, account, day))
}

/// Whether the daily cap of `account` is to be logged on the day `day`.
pub(super) fn first_over_cap(account: &str, day: i64) -> bool {
	static SEEN: Mutex<BTreeSet<(i64, String)>> = Mutex::new(BTreeSet::new());
	SEEN.lock()
		.is_ok_and(|mut seen| remember_series(&mut seen, account, day))
}

/// The alarms one scan of an account is to send: each key once, and no more of
/// them than an account is sent in a day, the earliest due first. The others
/// stay due for a later scan.
#[derive(Default)]
pub(super) struct Queue {
	keys: HashSet<String>,
	/// By the time each is due, then by key.
	pub(super) send: BTreeMap<(i64, String), Due>,
}

impl Queue {
	/// Queue the alarm `key`, due at `at`. When the queue is full it takes the
	/// place of the latest one, if it is due before it. `summary` is copied only
	/// when it is taken.
	pub(super) fn push(&mut self, at: i64, key: String, summary: &str, until: i64) {
		let place = (at, key);
		let later = self.send.len() >= PER_DAY
			&& self
				.send
				.last_key_value()
				.is_some_and(|(last, _)| *last < place);
		if later || !self.keys.insert(place.1.clone()) {
			return;
		}
		let due = Due {
			key: place.1.clone(),
			summary: summary.to_string(),
			until,
		};
		self.send.insert(place, due);
		if self.send.len() > PER_DAY
			&& let Some((_, dropped)) = self.send.pop_last()
		{
			self.keys.remove(&dropped.key);
		}
	}
}

#[cfg(test)]
mod tests {
	use std::collections::BTreeSet;

	use super::super::{Moved, State, due, parse};
	use super::{
		MAX_ALARMS, MAX_LOGGED, MAX_SUMMARY_OCTETS, MAX_UNKNOWN_ZONES, MAX_ZONE_CHARS, PER_DAY,
		Queue, kept_summary, remember, remember_series, shown_zone,
	};

	#[test]
	fn a_long_summary_is_cut_between_characters() {
		let whole = "s".repeat(MAX_SUMMARY_OCTETS);
		assert_eq!(kept_summary(&whole), whole);
		let cut = kept_summary(&"é".repeat(MAX_SUMMARY_OCTETS));
		assert!(cut.len() <= MAX_SUMMARY_OCTETS);
		assert!(cut.ends_with("é…"));
	}

	#[test]
	fn a_series_is_told_once_a_day_and_the_table_is_bounded() {
		let mut seen = BTreeSet::new();
		assert!(remember_series(&mut seen, "u", 1));
		assert!(!remember_series(&mut seen, "u", 1));
		assert!(remember_series(&mut seen, "u", 2));
		for at in 0..MAX_LOGGED * 2 {
			remember_series(&mut seen, &at.to_string(), 2);
		}
		assert_eq!(seen.len(), MAX_LOGGED);
	}

	#[test]
	fn the_unknown_zones_kept_are_bounded_in_number_and_length() {
		let mut seen = BTreeSet::new();
		for at in 0..MAX_UNKNOWN_ZONES * 4 {
			remember(&mut seen, &format!("{at}{}", "z".repeat(1000)));
		}
		assert_eq!(seen.len(), MAX_UNKNOWN_ZONES);
		assert!(seen.iter().all(|zone| zone.len() <= MAX_ZONE_CHARS));
	}

	#[test]
	fn an_unknown_zone_is_shown_cut_and_escaped() {
		let tzid = format!("a\n\u{1b}{}", "z".repeat(MAX_ZONE_CHARS * 2));
		let shown = shown_zone(&tzid);
		assert_eq!(
			shown,
			format!("a\\n\\u{{1b}}{}", "z".repeat(MAX_ZONE_CHARS - 3))
		);
	}

	#[test]
	fn a_scan_queues_each_alarm_once_and_no_more_than_a_day_sends() {
		let alarm = "BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:PT0S\r\nEND:VALARM\r\n";
		let event = |uid: usize| {
			format!(
				"BEGIN:VEVENT\r\nUID:{uid}\r\nDTSTART:20300101T100000Z\r\nSUMMARY:{}\r\n{}END:VEVENT\r\n",
				"s".repeat(100),
				alarm.repeat(MAX_ALARMS * 3),
			)
		};
		let ics = format!(
			"BEGIN:VCALENDAR\r\n{}END:VCALENDAR\r\n",
			(0..PER_DAY + 50).map(event).collect::<String>()
		);
		// 2030-01-01T10:00:00Z
		let now = 1_893_492_000;
		let floating = std::sync::Arc::new(crate::webdav::tz::Zone::Utc);
		let parsed = parse(&[ics], &floating, now);
		assert_eq!(parsed[0][0].alarms.len(), MAX_ALARMS);
		let mut queue = Queue::default();
		due(
			&parsed,
			&State::default(),
			now,
			&Moved::new(),
			&mut { usize::MAX },
			&std::sync::atomic::AtomicBool::new(false),
			&mut queue,
		);
		assert_eq!(queue.send.len(), PER_DAY);
	}
}
