//! The `VTIMEZONE` components of an iCalendar object (RFC 5545 §3.6.5).

use std::collections::HashMap;
use std::sync::Arc;

#[cfg(test)]
use super::retained;

use crate::webdav::caldav::unfold;
use crate::webdav::rrule;

use super::{DAY, Offsets, Stop, Zone};

/// What reading one definition over one span came to, failures included.
type Resolved = Result<Arc<Zone>, Stop>;

/// The `VTIMEZONE` components of one object, by their `TZID`, and the zones
/// its identifiers were resolved to.
#[derive(Debug, Default)]
pub(crate) struct Blocks {
	first: Option<String>,
	by_id: HashMap<String, String>,
	/// Each identifier is resolved once per object and range a zone is
	/// expanded for, however many times the object names it.
	/// A failure is kept too, so a definition is parsed once.
	pub(super) resolved: HashMap<((i64, i64), String), Resolved>,
	/// The definition text this object holds, counted for the tests.
	#[cfg(test)]
	held: retained::Held,
}

impl Blocks {
	pub(crate) fn read(ics: &str) -> Self {
		let mut blocks = Self::default();
		let mut current: Option<(Option<String>, String)> = None;
		for line in unfold(ics).lines() {
			let line = line.trim_end_matches('\r');
			if line.eq_ignore_ascii_case("BEGIN:VTIMEZONE") {
				current = Some((None, String::new()));
			} else if line.eq_ignore_ascii_case("END:VTIMEZONE") {
				if let Some((Some(id), body)) = current.take() {
					blocks.first.get_or_insert_with(|| id.clone());
					#[cfg(test)]
					blocks.held.add(body.len());
					blocks.by_id.insert(id, body);
				}
			} else if let Some((id, body)) = current.as_mut() {
				if let Some((name, value)) = line.split_once(':')
					&& name
						.split(';')
						.next()
						.is_some_and(|name| name.eq_ignore_ascii_case("TZID"))
				{
					*id = Some(value.trim().to_string());
				}
				body.push_str(line);
				body.push('\n');
			}
		}
		blocks
	}

	pub(super) fn get(&self, tzid: &str) -> Option<&str> {
		self.by_id.get(tzid).map(String::as_str)
	}

	/// The `TZID` of the first component.
	pub(super) fn first(&self) -> Option<&str> {
		self.first.as_deref()
	}
}

/// One `STANDARD` or `DAYLIGHT` sub-component.
#[derive(Default)]
struct Observance {
	/// `DTSTART`, a wall-clock time under `from`.
	start: Option<i64>,
	from: Option<i64>,
	to: Option<i64>,
	rrule: Option<String>,
	rdates: Vec<i64>,
}

/// `+hhmm` or `+hhmmss` in seconds.
fn utc_offset(value: &str) -> Option<i64> {
	let value = value.trim();
	let sign = match value.as_bytes().first()? {
		b'+' => 1,
		b'-' => -1,
		_ => return None,
	};
	let digits = &value[1..];
	if !matches!(digits.len(), 4 | 6) || !digits.bytes().all(|b| b.is_ascii_digit()) {
		return None;
	}
	let pair = |at: usize| digits.get(at..at + 2).and_then(|d| d.parse::<i64>().ok());
	let (minutes, seconds) = (pair(2)?, pair(4).unwrap_or(0));
	if minutes > 59 || seconds > 59 {
		return None;
	}
	let total = pair(0)? * 3600 + minutes * 60 + seconds;
	(total <= DAY).then_some(sign * total)
}

/// The bytes of a definition one unit of work reads.
const BYTES_PER_UNIT: usize = 256;

/// The changes of offset the component `block` describes over `span`. Its
/// text is paid for from `left` before it is read. `None` when it describes
/// none that can be read.
pub(super) fn build(
	block: &str,
	span: (i64, i64),
	left: &mut usize,
) -> Result<Option<Offsets>, Stop> {
	*left = left
		.checked_sub(block.len() / BYTES_PER_UNIT)
		.ok_or(Stop::TooMuchWork)?;
	// `(instant, offset from then on, offset before)`.
	let mut changes: Vec<(i64, i64, i64)> = Vec::new();
	let mut current: Option<Observance> = None;
	for line in block.lines() {
		let Some((name, value)) = line.split_once(':') else {
			continue;
		};
		let name = name.split(';').next().unwrap_or("").to_ascii_uppercase();
		let kind = value.trim().to_ascii_uppercase();
		let observed = matches!(kind.as_str(), "STANDARD" | "DAYLIGHT");
		if name == "BEGIN" && observed {
			current = Some(Observance::default());
		} else if name == "END" && observed {
			let Some(observance) = current.take() else {
				continue;
			};
			let (Some(start), Some(from), Some(to)) =
				(observance.start, observance.from, observance.to)
			else {
				return Ok(None);
			};
			for onset in onsets(start, from, &observance, span, left)? {
				changes.push((onset.saturating_sub(from), to, from));
			}
		} else if let Some(observance) = current.as_mut() {
			match name.as_str() {
				"DTSTART" => observance.start = rrule::parse_datetime(value),
				"TZOFFSETFROM" => observance.from = utc_offset(value),
				"TZOFFSETTO" => observance.to = utc_offset(value),
				"RRULE" => observance.rrule = Some(value.trim().to_string()),
				"RDATE" => observance
					.rdates
					.extend(value.split(',').filter_map(rrule::parse_datetime)),
				_ => {}
			}
		}
	}
	changes.sort_unstable_by_key(|change| change.0);
	let Some(initial) = changes.first().map(|change| change.2) else {
		return Ok(None);
	};
	Ok(Some(Offsets {
		initial,
		transitions: changes.into_iter().map(|(at, to, _)| (at, to)).collect(),
		tail: None,
	}))
}

/// The wall-clock onsets of one observance that bear on `span`.
fn onsets(
	start: i64,
	from: i64,
	observance: &Observance,
	span: (i64, i64),
	left: &mut usize,
) -> Result<Vec<i64>, Stop> {
	let mut found = vec![start];
	found.extend_from_slice(&observance.rdates);
	*left = left.checked_sub(found.len()).ok_or(Stop::TooMuchWork)?;
	let Some(text) = &observance.rrule else {
		return Ok(found);
	};
	let mut rule = rrule::parse_rule(text)
		.filter(|rule| !rule.unsupported)
		.ok_or(Stop::Unsupported)?;
	// `UNTIL` is in UTC, the onsets are wall-clock times.
	rule.until = rule.until.map(|until| until.saturating_add(from));
	let high = span.1.saturating_add(2 * DAY);
	// The last onset before the range says which offset holds in it, however
	// long ago that was: the rule is read further back until one is found. A
	// rule that has ended has its last one by `UNTIL`.
	let anchor = span
		.0
		.saturating_sub(2 * DAY)
		.min(rule.until.unwrap_or(i64::MAX));
	let mut reach = 2 * 366 * DAY;
	let repeated = loop {
		// A counted rule is walked from its start whatever is asked.
		let low = match rule.count {
			Some(_) => start,
			None => anchor.saturating_sub(reach),
		};
		let (repeated, exceeded) = rrule::expand_shared(start, Some(&rule), low, high, left);
		if exceeded {
			return Err(Stop::TooMuchWork);
		}
		if low <= start || repeated.first().is_some_and(|onset| *onset <= anchor) {
			break repeated;
		}
		reach = reach.saturating_mul(2);
	};
	found.extend(repeated);
	Ok(found)
}
