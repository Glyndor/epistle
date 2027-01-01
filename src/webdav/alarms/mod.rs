//! Alarm emails: an event's `VALARM` with `ACTION:EMAIL` (or `DISPLAY`, sent
//! as an email) reaches the calendar's owner, for each occurrence. A reminder
//! is sent at least once: when the account is given to a new holder while a
//! delivery is under way, or after a crash between a delivery and its record,
//! it can go out twice. Alarms of one event whose triggers mean the same are
//! one, however each is written. What was
//! sent is kept by digest, with the count of the day, in `alarms-sent.json` in
//! the account's folder, outside what WebDAV serves, so a restart does not
//! send it again. A file that does not parse is replaced by a new record,
//! which sends no alarm due before it was started. When the record cannot be
//! written it is kept in the process and nothing more is sent until a write
//! works. An alarm more than an hour late is never sent.
//!
//! A recurring event is looked ahead as far as its longest trigger reaches, up
//! to [`window::MAX_LEAD`]. An alarm is forgotten once it is more than an hour
//! past the time it was due, as it cannot be sent any more. Rules of `DAILY` or
//! longer periods are followed; of an event that repeats more often, only the
//! first occurrence has its alarms, and that is logged.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::compose::{Bodies, Leaf, address_list, structured, unstructured};
use crate::config::{Caps, ConfigError};
use crate::limits::Target;
use crate::smtp::session::AcceptedMessage;
use crate::webdav::caldav::unfold;
use crate::webdav::rrule;

mod bounds;
mod expand;
mod held;
mod owner;
mod reading;
mod record;
pub mod scheduler;
mod window;

pub use owner::owner_of;
pub use record::State;

#[cfg(test)]
mod tests;

/// Alarm emails one account may have sent in a day.
pub(crate) const PER_DAY: usize = 200;

/// Characters of an event's summary the `Subject` of its alarm keeps; the body
/// has all of the summary that is kept.
const MAX_SUBJECT_CHARS: usize = 200;

/// How late an alarm may be sent, in seconds counted from the instant it is
/// due, whatever the start of its occurrence.
const LATE: i64 = 3600;

/// The first instant at which the alarm due at `at` is too late to be sent, and
/// so from which its record is no longer needed.
fn too_late_from(at: i64) -> i64 {
	at.saturating_add(LATE + 1)
}

/// Occurrences are looked for this far ahead of now, for triggers that come
/// before their start, and further for an event whose triggers need it.
const AHEAD: i64 = 7 * 86_400;

/// One alarm of one occurrence that is due.
#[derive(Debug, Clone, PartialEq)]
pub struct Due {
	pub key: String,
	pub summary: String,
	/// The time from which the alarm can no longer be due.
	pub until: i64,
}

/// The trigger of an alarm: relative to the start (or the end, when `end`),
/// or at an instant.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Trigger {
	Relative { offset: i64, end: bool },
	Absolute(i64),
}

/// The alarms of one event and where its occurrences start.
struct Event {
	uid: String,
	start: i64,
	/// The start as wall-clock time, read as UTC, in `zone` (`None`: UTC).
	wall: i64,
	zone: Option<std::sync::Arc<crate::webdav::tz::Zone>>,
	/// Seconds from the start to the end; `0` without an end.
	duration: i64,
	summary: String,
	rrule: Option<String>,
	/// The starts `EXDATE` removes from the recurrence set.
	exdates: Vec<i64>,
	/// The start of the occurrence this object overrides (`RECURRENCE-ID`).
	recurrence: Option<i64>,
	/// The day, as a day number of the wall clock, a date-only `RECURRENCE-ID`
	/// names: the occurrence of that day in the zone of the series.
	recurrence_day: Option<i64>,
	/// Whether the event is `STATUS:CANCELLED`.
	cancelled: bool,
	/// Whether an alarm was left out for the length of its `TRIGGER` line.
	long_trigger: bool,
	alarms: Vec<Trigger>,
}

/// A date-time read from a content line: its instant, its wall-clock time read
/// as UTC, and its zone (`None`: UTC).
struct Zoned {
	utc: i64,
	wall: i64,
	zone: Option<std::sync::Arc<crate::webdav::tz::Zone>>,
}

/// One day, in seconds.
const DAY: i64 = 86_400;

/// The work one object may take to read its time zones, which are resolved
/// as the calendar queries resolve them.
const ZONE_WORK: usize = 100_000;

/// The zones of one calendar object: its `VTIMEZONE`s, and the floating zone
/// of the calendar.
struct Zones {
	resolver: crate::webdav::tz::Resolver,
	blocks: crate::webdav::tz::Blocks,
	floating: std::sync::Arc<crate::webdav::tz::Zone>,
	left: usize,
}

impl Zones {
	fn new(
		ics: &str,
		floating: std::sync::Arc<crate::webdav::tz::Zone>,
		start: i64,
		end: i64,
	) -> Self {
		let mut resolver = crate::webdav::tz::Resolver::default();
		resolver.cover(start, end);
		Self {
			resolver,
			blocks: crate::webdav::tz::Blocks::read(ics),
			floating,
			left: ZONE_WORK,
		}
	}

	/// The zone `tzid` names. An unknown one is logged once and gives `None`.
	fn named(&mut self, tzid: &str) -> Option<std::sync::Arc<crate::webdav::tz::Zone>> {
		let zone = self
			.resolver
			.zone(tzid, &mut self.blocks, &mut self.left)
			.ok()?;
		if matches!(*zone, crate::webdav::tz::Zone::Unknown) {
			if bounds::first_unknown_zone(tzid) {
				tracing::warn!(
					tzid = %bounds::shown_zone(tzid),
					"an alarm names a time zone that is unknown: it is skipped"
				);
			}
			return None;
		}
		Some(zone)
	}
}

/// The date-time `value` gives under the parameters of `head`: UTC when it says
/// so, else its `TZID` zone, else the calendar's floating zone.
fn zoned_at(head: &str, value: &str, zones: &mut Zones) -> Option<Zoned> {
	let value = value.trim();
	if value.ends_with('Z') {
		let utc = rrule::parse_datetime(value)?;
		return Some(Zoned {
			utc,
			wall: utc,
			zone: None,
		});
	}
	// The wall-clock time, as if it were UTC, then moved into its zone.
	let wall = rrule::parse_datetime(&format!("{value}Z"))?;
	let zone = match head
		.split(';')
		.find_map(|param| param.strip_prefix("TZID="))
	{
		Some(tzid) => zones.named(tzid.trim_matches('"'))?,
		None => zones.floating.clone(),
	};
	if matches!(*zone, crate::webdav::tz::Zone::Unknown) {
		return None;
	}
	let utc = zone.to_utc(wall).0;
	Some(Zoned {
		utc,
		wall,
		zone: Some(zone),
	})
}

/// The date-time a content line gives, after its first colon.
fn zoned_line(line: &str, zones: &mut Zones) -> Option<Zoned> {
	let (head, value) = line.split_once(':')?;
	zoned_at(head, value, zones)
}

/// The events of the calendar object `ics` that have a start, with their
/// alarms of `ACTION:EMAIL` or `ACTION:DISPLAY` whose trigger reads.
fn events_of(ics: &str, zones: &mut Zones) -> Vec<Event> {
	let mut events = Vec::new();
	let mut event: Option<(Option<i64>, Option<i64>, Event)> = None;
	// The `ACTION` and `TRIGGER` lines of the alarm being read.
	let mut alarm: Option<(Option<String>, Option<String>)> = None;
	for line in unfold(ics).lines().map(|line| line.trim_end_matches('\r')) {
		let upper = line.to_ascii_uppercase();
		if upper == "BEGIN:VEVENT" {
			event = Some((
				None,
				None,
				Event {
					uid: String::new(),
					start: 0,
					wall: 0,
					zone: None,
					duration: 0,
					summary: String::new(),
					rrule: None,
					exdates: Vec::new(),
					recurrence: None,
					recurrence_day: None,
					cancelled: false,
					long_trigger: false,
					alarms: Vec::new(),
				},
			));
		} else if upper == "BEGIN:VALARM" {
			alarm = Some((None, None));
		} else if upper == "END:VALARM" {
			if let (Some((action, trigger)), Some((_, _, current))) = (alarm.take(), event.as_mut())
				&& matches!(action.as_deref(), Some("EMAIL" | "DISPLAY"))
				&& let Some(trigger) = trigger
			{
				if trigger.len() > bounds::MAX_TRIGGER_OCTETS {
					current.long_trigger = true;
				} else if let Some(parsed) = trigger_of(&trigger)
					&& current.alarms.len() < bounds::MAX_ALARMS
				{
					current.alarms.push(parsed);
				}
			}
		} else if upper == "END:VEVENT" {
			if let Some((start, end, mut current)) = event.take()
				&& let Some(start) = start
				&& !current.uid.is_empty()
			{
				current.start = start;
				current.duration = end.map_or(0, |end| end.saturating_sub(start).max(0));
				bounds::drop_too_long(&mut current);
				events.push(current);
			}
		} else if let Some((action, trigger)) = alarm.as_mut() {
			if upper.starts_with("ACTION:") {
				*action = Some(value_of(line).to_ascii_uppercase());
			} else if upper.starts_with("TRIGGER") {
				*trigger = Some(line.to_string());
			}
		} else if let Some((start, end, current)) = event.as_mut() {
			if upper.starts_with("UID:") {
				current.uid = value_of(line).to_string();
			} else if upper.starts_with("DTSTART") {
				let found = zoned_line(line, zones);
				*start = found.as_ref().map(|found| found.utc);
				if let Some(found) = found {
					current.wall = found.wall;
					current.zone = found.zone;
				}
			} else if upper.starts_with("DTEND") {
				*end = zoned_line(line, zones).map(|found| found.utc);
			} else if upper.starts_with("EXDATE") {
				if let Some((head, values)) = line.split_once(':') {
					current.exdates.extend(
						values
							.split(',')
							.filter_map(|value| zoned_at(head, value, zones))
							.map(|found| found.utc),
					);
				}
			} else if upper.starts_with("RECURRENCE-ID") {
				let value = value_of(line);
				if value.len() == 8 {
					current.recurrence_day = rrule::parse_datetime(&format!("{value}Z"))
						.map(|wall| wall.div_euclid(DAY));
				} else {
					current.recurrence = zoned_line(line, zones).map(|found| found.utc);
				}
			} else if upper.starts_with("STATUS:") {
				current.cancelled = value_of(line).eq_ignore_ascii_case("CANCELLED");
			} else if upper.starts_with("SUMMARY") {
				current.summary = bounds::kept_summary(value_of(line));
			} else if upper.starts_with("RRULE:") {
				current.rrule = Some(value_of(line).to_string());
			}
		}
	}
	events
}

/// The value of a content line, after its first colon.
fn value_of(line: &str) -> &str {
	line.split_once(':').map_or("", |(_, value)| value.trim())
}

/// The trigger a `TRIGGER` line gives. Its anchor is the start, or the end
/// with `RELATED=END`.
fn trigger_of(line: &str) -> Option<Trigger> {
	let value = value_of(line);
	if value.ends_with('Z') && value.contains('T') {
		return rrule::parse_datetime(value).map(Trigger::Absolute);
	}
	let end = line.to_ascii_uppercase().contains("RELATED=END");
	// One longer than the longest lead is left out.
	crate::webdav::caldav_filter_ical::duration(value)
		.filter(|offset| offset.unsigned_abs() <= window::MAX_LEAD.unsigned_abs())
		.map(|offset| Trigger::Relative { offset, end })
}

/// The occurrences moved by overrides, by UID: the RECURRENCE-ID of each. It is
/// built over every collection of an account before any is judged.
pub type Moved = BTreeMap<String, std::collections::BTreeSet<Replaced>>;

/// What an override replaces: one occurrence by its start, or the occurrence
/// of one day (a date-only `RECURRENCE-ID`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Replaced {
	At(i64),
	Day(i64),
}

/// The events of each calendar object of `objects`, parsed once for a scan at
/// `now`.
fn parse(
	objects: &[String],
	floating: &std::sync::Arc<crate::webdav::tz::Zone>,
	now: i64,
) -> Vec<Vec<Event>> {
	objects
		.iter()
		.map(|ics| {
			let mut zones = Zones::new(
				ics,
				floating.clone(),
				now - LATE - window::MAX_LEAD,
				now + window::MAX_LEAD,
			);
			events_of(ics, &mut zones)
		})
		.collect()
}

/// Add to `moved` the occurrences the overrides in `parsed` move, at most
/// `room` more of them. An event whose `UID` is too long has no alarms, so its
/// overrides are not kept.
fn moved_into(parsed: &[Vec<Event>], moved: &mut Moved, room: &mut usize) {
	for events in parsed {
		for event in events {
			let replaced = [
				event.recurrence.map(Replaced::At),
				event.recurrence_day.map(Replaced::Day),
			];
			for replaced in replaced.into_iter().flatten() {
				if *room == 0 || event.uid.len() > bounds::MAX_UID_OCTETS {
					break;
				}
				if moved.entry(event.uid.clone()).or_default().insert(replaced) {
					*room -= 1;
				}
			}
		}
	}
}

/// Queue what is due for the `parsed` events of a scan at `now` (epoch
/// seconds). An alarm more than an hour late is never due, nor is one whose key
/// is in `state` or that fell due before a replaced record was started. `moved`
/// is the set of [`moved_into`] over every collection of the account: an
/// occurrence it names is the override's. The recurrences are walked within
/// `work`, the steps left to the account in this scan; once none is left, the
/// events with a rule that remain are not judged, while the others, which take
/// no step, still are. Once `stop` is set nothing more is judged.
fn due(
	parsed: &[Vec<Event>],
	state: &State,
	now: i64,
	moved: &Moved,
	work: &mut usize,
	stop: &AtomicBool,
	queue: &mut bounds::Queue,
) {
	for events in parsed {
		for event in events {
			if stop.load(Ordering::Relaxed) {
				return;
			}
			let out_of_work = *work == 0 && event.rrule.is_some();
			if event.cancelled || event.alarms.is_empty() || out_of_work {
				continue;
			}
			crate::pause::at("alarms_event", &event.uid);
			let (occurrences, short) = expand::occurrences(event, now, work);
			if short && bounds::first_short_series(&event.uid, now.div_euclid(DAY)) {
				tracing::warn!(
					uid = %event.uid.escape_debug(),
					"an event's recurrence cannot be followed: some of its alarms are not sent"
				);
			}
			for (occurrence, wall) in occurrences {
				let is_moved = moved.get(&event.uid).is_some_and(|set| {
					set.contains(&Replaced::At(occurrence))
						|| set.contains(&Replaced::Day(wall.div_euclid(DAY)))
				});
				if event.recurrence.is_none() && event.recurrence_day.is_none() && is_moved {
					continue;
				}
				let end = occurrence.saturating_add(event.duration);
				for trigger in &event.alarms {
					let at = match *trigger {
						Trigger::Relative {
							offset,
							end: from_end,
						} => (if from_end { end } else { occurrence }).saturating_add(offset),
						Trigger::Absolute(at) if occurrence == event.start => at,
						Trigger::Absolute(_) => continue,
					};
					let until = too_late_from(at);
					// Not yet, or too late and never sent: nothing to record.
					if now < at || now >= until || state.since.is_some_and(|since| at < since) {
						continue;
					}
					let digest = key(&event.uid, occurrence, trigger);
					if state.sent.contains_key(&digest) {
						continue;
					}
					queue.push(at, digest, &event.summary, until);
				}
			}
		}
	}
}

/// Whether any scope of `config` turns alarm emails on.
pub fn any_enabled(config: &crate::config::Config) -> bool {
	config.limits.calendar_email_alarms == Some(true)
		|| config
			.limit_scopes
			.iter()
			.any(|scope| scope.caps.calendar_email_alarms == Some(true))
}

/// The domains an account holds addresses in, as its scopes name them.
pub(crate) fn target_of(directory: &crate::smtp::directory::Directory, account: &str) -> Target {
	let domains = directory
		.addresses_for(account)
		.iter()
		.filter_map(|address| {
			address
				.rsplit_once('@')
				.map(|(_, domain)| domain.to_string())
		})
		.collect();
	Target::account(account, domains)
}

/// Whether the alarms of `account` are sent under `directory`.
pub fn enabled_for(directory: &crate::smtp::directory::Directory, account: &str) -> bool {
	directory
		.limits()
		.calendar_email_alarms(&target_of(directory, account))
}

/// The email that tells the owner of an alarm. It goes from nobody, so no
/// answer can come back to it, and is never sent to an attendee.
pub fn reminder(owner: &str, summary: &str) -> Option<AcceptedMessage> {
	// A control character cannot go into a header: the alarm is still sent.
	let summary = summary.replace(char::is_control, " ");
	let summary = match summary.trim() {
		"" => "(no title)",
		text => text,
	};
	// A long word cannot be folded, and a header line has at most 998 octets.
	let subject = match summary.char_indices().nth(MAX_SUBJECT_CHARS) {
		Some((end, _)) => format!("Reminder: {}…", &summary[..end]),
		None => format!("Reminder: {summary}"),
	};
	let headers = [
		address_list("From", &[format!("<{owner}>")]).ok()?,
		address_list("To", &[format!("<{owner}>")]).ok()?,
		unstructured("Subject", &subject).ok()?,
		structured("Date", &crate::clock::rfc5322(std::time::SystemTime::now())).ok()?,
		structured("Auto-Submitted", "auto-generated").ok()?,
	];
	let root = Bodies {
		text: Some(Leaf::text("plain", &format!("Reminder: {summary}\r\n"))),
		..Bodies::default()
	}
	.assemble();
	Some(AcceptedMessage {
		reverse_path: String::new(),
		recipients: vec![owner.to_string()],
		data: crate::compose::write(&headers, &root).ok()?,
		require_tls: false,
		mailbox: None,
		tlsrpt_verified: false,
		sender_verified: false,
		no_dsn: Vec::new(),
	})
}

/// The `Caps` check of `calendar_email_alarms`: a narrower scope may not turn
/// it on under a wider one that holds it off.
pub fn check_email_alarms(label: &str, caps: &Caps, above: &[&Caps]) -> Result<(), ConfigError> {
	if caps.calendar_email_alarms == Some(true)
		&& above
			.iter()
			.any(|wider| wider.calendar_email_alarms == Some(false))
	{
		return Err(ConfigError::Invalid(format!(
			"{label} calendar_email_alarms = true is looser than a wider scope's false"
		)));
	}
	Ok(())
}

/// The digest that names one alarm: its event, the start of its occurrence and
/// what its trigger means, so that one rewritten in another form keeps its key.
fn key(uid: &str, occurrence: i64, trigger: &Trigger) -> String {
	let when = match *trigger {
		Trigger::Relative { offset, end: false } => format!("start {offset}"),
		Trigger::Relative { offset, end: true } => format!("end {offset}"),
		Trigger::Absolute(at) => format!("at {at}"),
	};
	let text = format!("{uid}\n{occurrence}\n{when}");
	ring::digest::digest(&ring::digest::SHA256, text.as_bytes())
		.as_ref()
		.iter()
		.map(|byte| format!("{byte:02x}"))
		.collect()
}
