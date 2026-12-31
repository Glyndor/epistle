//! The properties of one component that say when it happens.

use std::sync::Arc;

use crate::webdav::caldav_filter_ical::duration;
use crate::webdav::rrule;

/// The longest `TZID`, in bytes, a time is read with.
const MAX_TZID: usize = 255;

/// The most `RDATE` and `EXDATE` times one component holds: more than any
/// request's work covers.
pub(in crate::webdav) const MAX_DATES: usize = 100_000;

/// How a written time is read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(in crate::webdav) enum Clock {
	/// It ends in `Z`.
	Utc,
	/// It names no zone: it is read in the calendar's.
	#[default]
	Floating,
	/// It carries a `TZID`.
	Zoned(Arc<str>),
}

/// A date or date-time as it is written.
#[derive(Debug, Clone)]
pub(in crate::webdav) struct Written {
	/// The wall-clock time, in seconds counted as if it were UTC.
	pub(in crate::webdav) local: i64,
	pub(in crate::webdav) clock: Clock,
	/// A `DATE`, not a date-time.
	pub(in crate::webdav) date: bool,
}

impl Written {
	fn read(params: &Params, value: &str) -> Option<Self> {
		let value = value.trim();
		let local = rrule::parse_datetime(value)?;
		let date = value.len() == 8 || params.date;
		let clock = if value.ends_with(['Z', 'z']) {
			Clock::Utc
		} else {
			match &params.tzid {
				Some(tzid) if !date => Clock::Zoned(Arc::clone(tzid.as_ref()?)),
				_ => Clock::Floating,
			}
		};
		Some(Self { local, clock, date })
	}
}

/// The parameters of one property line, read once for all the times it lists.
struct Params {
	/// `VALUE=DATE`.
	date: bool,
	/// The `TZID`, shared by the times of the line: `Some(None)` when it is
	/// too long to be read.
	tzid: Option<Option<Arc<str>>>,
}

impl Params {
	fn read(params: &str) -> Self {
		Self {
			date: param(params, "VALUE").is_some_and(|kind| kind.eq_ignore_ascii_case("DATE")),
			tzid: param(params, "TZID")
				.map(|tzid| (tzid.len() <= MAX_TZID).then(|| Arc::from(tzid))),
		}
	}
}

/// The value of the parameter `name`, unquoted. A `;` inside quotes does not
/// end a parameter.
fn param<'a>(params: &'a str, name: &str) -> Option<&'a str> {
	let mut quoted = false;
	params
		.split(|c: char| {
			if c == '"' {
				quoted = !quoted;
			}
			c == ';' && !quoted
		})
		.filter_map(|part| part.split_once('='))
		.find(|(key, _)| key.trim().eq_ignore_ascii_case(name))
		.map(|(_, value)| value.trim().trim_matches('"'))
}

/// Where an `RDATE` period ends.
#[derive(Debug, Clone)]
pub(in crate::webdav) enum PeriodEnd {
	At(Written),
	After(i64),
}

/// When one component happens, and how it counts.
#[derive(Debug, Clone, Default)]
pub(in crate::webdav) struct Timing {
	pub(in crate::webdav) uid: String,
	pub(in crate::webdav) start: Option<Written>,
	/// `DTEND`, or `DUE` of a `VTODO`.
	pub(in crate::webdav) end: Option<Written>,
	pub(in crate::webdav) duration: Option<i64>,
	/// The weeks and days of `duration`, which count on the calendar.
	pub(in crate::webdav) duration_nominal: i64,
	pub(in crate::webdav) rrule: Option<String>,
	/// Each `RDATE`, with the end of its period when it is one.
	pub(in crate::webdav) rdates: Vec<(Written, Option<PeriodEnd>)>,
	/// A time of the component is written but cannot be read, so when it
	/// happens, or does not, is not known.
	pub(in crate::webdav) unreadable: bool,
	/// It lists more than [`MAX_DATES`] times: the rest were not read.
	pub(in crate::webdav) too_many_dates: bool,
	pub(in crate::webdav) exdates: Vec<Written>,
	pub(in crate::webdav) recurrence_id: Option<Written>,
	/// `RECURRENCE-ID;RANGE=THISANDFUTURE`.
	pub(in crate::webdav) this_and_future: bool,
	pub(in crate::webdav) cancelled: bool,
	pub(in crate::webdav) tentative: bool,
	pub(in crate::webdav) transparent: bool,
}

impl Timing {
	/// Apply one property: its uppercased name, its parameters and its value.
	pub(in crate::webdav) fn apply(&mut self, name: &str, params: &str, value: &str) {
		match name {
			"UID" => self.uid = value.trim().to_string(),
			"DTSTART" => self.start = self.read(Written::read(&Params::read(params), value)),
			"DTEND" => self.end = self.read(Written::read(&Params::read(params), value)),
			"DURATION" => {
				self.duration = self.read(duration(value));
				self.duration_nominal = value
					.split('T')
					.next()
					.and_then(duration)
					.unwrap_or_default();
			}
			"RRULE" => self.rrule = Some(value.trim().to_string()),
			"RDATE" => {
				let params = Params::read(params);
				for item in value.split(',') {
					if !self.takes_date() {
						break;
					}
					let (start, end) = match item.split_once('/') {
						Some((start, end)) => (start, Some(end)),
						None => (item, None),
					};
					let end = end.and_then(|end| {
						self.read(
							duration(end)
								.map(PeriodEnd::After)
								.or_else(|| Written::read(&params, end).map(PeriodEnd::At)),
						)
					});
					if let Some(start) = self.read(Written::read(&params, start)) {
						self.rdates.push((start, end));
					}
				}
			}
			"EXDATE" => {
				let params = Params::read(params);
				for item in value.split(',') {
					if !self.takes_date() {
						break;
					}
					if let Some(date) = self.read(Written::read(&params, item)) {
						self.exdates.push(date);
					}
				}
			}
			"RECURRENCE-ID" => {
				self.recurrence_id = self.read(Written::read(&Params::read(params), value));
				self.this_and_future = param(params, "RANGE")
					.is_some_and(|range| range.eq_ignore_ascii_case("THISANDFUTURE"));
			}
			"STATUS" => {
				self.cancelled = value.trim().eq_ignore_ascii_case("CANCELLED");
				self.tentative = value.trim().eq_ignore_ascii_case("TENTATIVE");
			}
			"TRANSP" => self.transparent = value.trim().eq_ignore_ascii_case("TRANSPARENT"),
			_ => {}
		}
	}

	/// Whether the lists have room for one more time, checked before it is
	/// stored.
	fn takes_date(&mut self) -> bool {
		let room = self.rdates.len() + self.exdates.len() < MAX_DATES;
		self.too_many_dates |= !room;
		room
	}

	/// What cannot be read is never answered as free or absent: a value that
	/// is written and not understood marks the component, which is then
	/// refused.
	fn read<T>(&mut self, value: Option<T>) -> Option<T> {
		self.unreadable |= value.is_none();
		value
	}

	/// Whether the component takes up time.
	pub(in crate::webdav) fn takes_time(&self) -> bool {
		!self.cancelled && !self.transparent
	}

	/// Whether the component replaces one occurrence (or that one and the
	/// later ones) of a series. A `RECURRENCE-ID` names that instance alone:
	/// an `RRULE` or `RDATE` beside it is not expanded.
	pub(in crate::webdav) fn is_override(&self) -> bool {
		self.recurrence_id.is_some()
	}
}
