//! The instances of the components of one calendar object: recurrence expanded
//! in the wall-clock time of its zone, with `EXDATE`, `RDATE` and the
//! `RECURRENCE-ID` overrides applied. Free-busy and `calendar-query` both read
//! times through this.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use super::rrule;
use super::tz::{Blocks, Resolver, Stop, Zone};

mod timing;
pub(in crate::webdav) use timing::{Clock, PeriodEnd, Timing, Written};

const DAY: i64 = 86_400;

/// The components of one object.
pub(in crate::webdav) struct Object {
	members: Vec<Timing>,
	/// The overrides of each `UID`.
	overrides: HashMap<String, Vec<usize>>,
	/// The other components of each `UID`.
	series: HashMap<String, Vec<usize>>,
}

impl Object {
	pub(in crate::webdav) fn new(members: Vec<Timing>) -> Self {
		let mut overrides: HashMap<String, Vec<usize>> = HashMap::new();
		let mut series: HashMap<String, Vec<usize>> = HashMap::new();
		for (index, member) in members.iter().enumerate() {
			// Without a `UID` nothing ties one component to another.
			if member.uid.is_empty() {
				continue;
			}
			let group = if member.is_override() {
				&mut overrides
			} else {
				&mut series
			};
			group.entry(member.uid.clone()).or_default().push(index);
		}
		Self {
			members,
			overrides,
			series,
		}
	}

	pub(in crate::webdav) fn len(&self) -> usize {
		self.members.len()
	}

	pub(in crate::webdav) fn member(&self, index: usize) -> &Timing {
		&self.members[index]
	}

	/// The components of `uid` that are not overrides.
	pub(in crate::webdav) fn series_of(&self, uid: &str) -> &[usize] {
		self.series.get(uid).map_or(&[], Vec::as_slice)
	}

	fn overrides_of(&self, uid: &str) -> &[usize] {
		self.overrides.get(uid).map_or(&[], Vec::as_slice)
	}
}

/// What reading a written time needs.
pub(in crate::webdav) struct Context<'a> {
	pub(in crate::webdav) resolver: &'a mut Resolver,
	pub(in crate::webdav) blocks: &'a mut Blocks,
	/// The zone of floating times and dates.
	pub(in crate::webdav) floating: &'a Arc<Zone>,
	/// Set when the request is gone: the long loops stop.
	pub(in crate::webdav) cancel: Option<&'a AtomicBool>,
}

impl Context<'_> {
	/// Stop as if the work had run out once the request is gone.
	fn live(&self) -> Result<(), Stop> {
		match self.cancel {
			Some(cancel) if cancel.load(Ordering::Relaxed) => Err(Stop::TooMuchWork),
			_ => Ok(()),
		}
	}
}

/// One occurrence, from `start` to `end` in UTC.
pub(in crate::webdav) struct Instance {
	pub(in crate::webdav) start: i64,
	pub(in crate::webdav) end: i64,
	/// The component whose properties it has.
	pub(in crate::webdav) member: usize,
}

/// The instances one component gives.
#[derive(Default)]
pub(in crate::webdav) struct Found {
	pub(in crate::webdav) instances: Vec<Instance>,
	/// Occurrences, exceptions, overrides and zone steps handled.
	pub(in crate::webdav) charged: usize,
	/// The work ran out: the instances are only the ones found.
	pub(in crate::webdav) exceeded: bool,
	/// A rule that can reach the window was expanded without the parts that
	/// are not evaluated: finding no instance there does not show there is none.
	pub(in crate::webdav) partial: bool,
}

#[derive(Clone, Copy)]
enum Length {
	/// The same number of seconds for every occurrence.
	Exact(i64),
	/// Days on the calendar, whatever the clocks do.
	Nominal(i64),
	/// Days on the calendar, then seconds.
	Mixed { nominal: i64, exact: i64 },
}

impl Length {
	fn seconds(self) -> i64 {
		match self {
			Length::Exact(n) | Length::Nominal(n) => n,
			Length::Mixed { nominal, exact } => nominal.saturating_add(exact),
		}
	}
}

struct Shape {
	zone: Arc<Zone>,
	length: Length,
}

impl Shape {
	fn of(
		member: &Timing,
		start: &Written,
		context: &mut Context<'_>,
		left: &mut usize,
		charged: &mut usize,
	) -> Result<Self, Stop> {
		let zone = zone_of(start, context, left, charged)?;
		let length = match (&member.end, member.duration) {
			(Some(end), _) if end.date && start.date => Length::Nominal(end.local - start.local),
			(Some(end), _) => {
				let other = zone_of(end, context, left, charged)?;
				Length::Exact(other.to_utc(end.local).0 - zone.to_utc(start.local).0)
			}
			(None, Some(seconds)) if start.date => Length::Nominal(seconds),
			(None, Some(seconds)) if member.duration_nominal == 0 => Length::Exact(seconds),
			(None, Some(seconds)) => Length::Mixed {
				nominal: member.duration_nominal,
				exact: seconds.saturating_sub(member.duration_nominal),
			},
			(None, None) if start.date => Length::Nominal(DAY),
			(None, None) => Length::Exact(0),
		};
		let length = match length {
			Length::Exact(n) => Length::Exact(n.max(0)),
			Length::Nominal(n) => Length::Nominal(n.max(0)),
			Length::Mixed { nominal, exact } => Length::Mixed {
				nominal: nominal.max(0),
				exact: exact.max(0),
			},
		};
		Ok(Self { zone, length })
	}

	/// The instants of the occurrence at the wall-clock time `local`.
	fn at(&self, local: i64) -> (i64, i64) {
		let (first, last) = self.zone.to_utc(local);
		let end = match self.length {
			Length::Exact(n) => last.saturating_add(n),
			Length::Nominal(n) => self.zone.to_utc(local.saturating_add(n)).1.max(first),
			Length::Mixed { nominal, exact } => self
				.zone
				.to_utc(local.saturating_add(nominal))
				.1
				.saturating_add(exact)
				.max(first),
		};
		(first, end)
	}
}

fn zone_of(
	written: &Written,
	context: &mut Context<'_>,
	left: &mut usize,
	charged: &mut usize,
) -> Result<Arc<Zone>, Stop> {
	match &written.clock {
		Clock::Utc => Ok(Arc::new(Zone::Utc)),
		Clock::Floating => Ok(Arc::clone(context.floating)),
		Clock::Zoned(tzid) => {
			let before = *left;
			let zone = context.resolver.zone(tzid, context.blocks, left);
			*charged += before - *left;
			zone
		}
	}
}

/// The earliest and latest instant `written` may name. Zone steps are paid
/// for from `left` and added to `charged`.
pub(in crate::webdav) fn instant(
	written: &Written,
	context: &mut Context<'_>,
	left: &mut usize,
	charged: &mut usize,
) -> Result<(i64, i64), Stop> {
	let zone = zone_of(written, context, left, charged)?;
	Ok(zone.to_utc(written.local))
}

/// An override of the occurrence at `at` and of every later one.
struct Following {
	at: i64,
	member: usize,
	shift: i64,
	length: i64,
}

/// The `UNTIL` of a series as a wall-clock time of its zone. `date_start` is
/// set when the series starts on a date.
pub(in crate::webdav) fn local_until(
	text: &str,
	until: Option<i64>,
	date_start: bool,
	zone: &Zone,
) -> Option<i64> {
	let until = until?;
	match rrule::until_text(text) {
		// A date includes its whole day.
		Some(written) if written.len() == 8 && !date_start => Some(until.saturating_add(DAY - 1)),
		Some(written) if written.ends_with('Z') => Some(zone.to_local(until)),
		_ => Some(until),
	}
}

/// The instances of the component at `index` that may reach `window`. An
/// override gives itself; a series gives its occurrences, leaving out the
/// ones excluded or overridden. Work is paid for from `left`.
///
/// With `strict`, a rule that is not evaluated is an error when it can reach
/// the window, because leaving its occurrences out would read as free time;
/// without it, the rule is expanded leaving those parts out.
pub(in crate::webdav) fn instances(
	object: &Object,
	index: usize,
	window: (i64, i64),
	strict: bool,
	context: &mut Context<'_>,
	left: &mut usize,
) -> Result<Found, Stop> {
	let mut found = Found::default();
	let member = object.member(index);
	if member.too_many_dates {
		return Err(Stop::TooMuchWork);
	}
	if member.unreadable {
		return Err(Stop::Unsupported);
	}
	let Some(start) = &member.start else {
		return Ok(found);
	};
	let shape = match Shape::of(member, start, context, left, &mut found.charged) {
		Ok(shape) => shape,
		Err(Stop::TooMuchWork) => return Err(Stop::TooMuchWork),
		Err(stop) if start.local.saturating_sub(DAY) < window.1 => return Err(stop),
		Err(_) => return Ok(found),
	};
	if member.is_override() {
		let (first, end) = shape.at(start.local);
		found.instances.push(Instance {
			start: first,
			end,
			member: index,
		});
		return Ok(found);
	}

	// The lists are paid for before they are read.
	let overrides = object.overrides_of(&member.uid);
	let listed = member.exdates.len() + member.rdates.len() + overrides.len();
	found.charged += listed;
	let Some(rest) = left.checked_sub(listed) else {
		*left = 0;
		found.exceeded = true;
		return Ok(found);
	};
	*left = rest;
	let mut excluded = HashSet::new();
	let mut excluded_days = HashSet::new();
	for date in &member.exdates {
		context.live()?;
		if date.date && !start.date {
			excluded_days.insert(date.local.div_euclid(DAY));
			continue;
		}
		match instant(date, context, left, &mut found.charged) {
			Ok((at, _)) => {
				excluded.insert(at);
			}
			// An exclusion in a zone that is not evaluated excludes nothing.
			Err(Stop::Unsupported) => {}
			Err(stop) => return Err(stop),
		}
	}
	let mut following = Vec::new();
	for &other in overrides {
		context.live()?;
		let replacement = object.member(other);
		let moved = replacement.start.as_ref();
		let Some(id) = &replacement.recurrence_id else {
			continue;
		};
		// A cancelled occurrence is excluded whether or not it says when it was.
		if moved.is_none() && !replacement.cancelled {
			continue;
		}
		// A cancellation from an occurrence on frees that one and the later ones.
		let cancels_on = replacement.cancelled && replacement.this_and_future;
		if id.date && !start.date {
			// A day names the occurrence of that day, as a date EXDATE does.
			excluded_days.insert(id.local.div_euclid(DAY));
			if !cancels_on {
				continue;
			}
		}
		let at = match instant(id, context, left, &mut found.charged) {
			Ok((at, _)) => at,
			// Which occurrence it replaces is not known, so the answer is
			// short of it.
			Err(Stop::Unsupported) if !strict => {
				found.partial = true;
				continue;
			}
			Err(Stop::Unsupported) if start.local.saturating_sub(DAY) >= window.1 => continue,
			Err(stop) => return Err(stop),
		};
		excluded.insert(at);
		let change = if cancels_on {
			Some((0, shape.length.seconds()))
		} else if replacement.this_and_future
			&& let Some(moved) = moved
		{
			match Shape::of(replacement, moved, context, left, &mut found.charged) {
				Ok(own) => {
					let (first, end) = own.at(moved.local);
					Some((first.saturating_sub(at), end.saturating_sub(first)))
				}
				Err(Stop::Unsupported) => None,
				Err(stop) => return Err(stop),
			}
		} else {
			None
		};
		if let Some((shift, length)) = change {
			following.push(Following {
				at,
				member: other,
				shift,
				length,
			});
		}
	}
	following.sort_unstable_by_key(|change| change.at);

	let mut periods = Vec::new();
	for (date, end) in &member.rdates {
		context.live()?;
		// A `DATE` among date-times, or the reverse, is not a time of this
		// series: the object is refused rather than read at midnight.
		if date.date != start.date {
			return Err(Stop::Unsupported);
		}
		let length = match end {
			Some(PeriodEnd::After(seconds)) => Some(*seconds),
			Some(PeriodEnd::At(end)) => {
				let to = instant(end, context, left, &mut found.charged)?;
				let from = instant(date, context, left, &mut found.charged)?;
				Some(to.0 - from.0)
			}
			None => None,
		};
		let local = if date.clock == start.clock {
			date.local
		} else {
			let (at, _) = instant(date, context, left, &mut found.charged)?;
			shape.zone.to_local(at)
		};
		periods.push((local, length.map(|n| n.max(0))));
	}

	let longest = periods
		.iter()
		.filter_map(|period| period.1)
		.chain(following.iter().map(|change| change.length))
		.fold(shape.length.seconds(), i64::max);
	let margin = shape.zone.margin();
	let forward = following
		.iter()
		.map(|change| change.shift)
		.fold(0, i64::max);
	let back = following
		.iter()
		.map(|change| change.shift)
		.fold(0, i64::min);
	let from = window
		.0
		.saturating_sub(longest)
		.saturating_sub(forward)
		.saturating_sub(margin);
	let to = window.1.saturating_sub(back).saturating_add(margin);
	periods.retain(|period| period.0 >= from && period.0 < to);

	let single = (start.local >= from && start.local < to).then_some(start.local);
	let mut occurrences = Vec::new();
	match member.rrule.as_deref() {
		None => occurrences.extend(single),
		Some(text) => {
			let parsed = rrule::parse_rule(text);
			let until = parsed
				.as_ref()
				.and_then(|rule| rule.until)
				.or_else(|| rrule::until_of(text));
			let reaches = start.local.saturating_sub(margin) < window.1
				&& until.is_none_or(|until| until.saturating_add(margin) >= from);
			match parsed.filter(|rule| !strict || !rule.unsupported) {
				Some(mut rule) => {
					found.partial |= rule.unsupported && reaches;
					rule.until = local_until(text, rule.until, start.date, &shape.zone);
					let before = *left;
					let (repeated, exceeded) =
						rrule::expand_shared(start.local, Some(&rule), from, to, left);
					found.charged += before - *left;
					found.exceeded |= exceeded;
					occurrences = repeated;
				}
				None if !strict => {
					// The start is an occurrence whatever the rule says; what
					// else it names is not known.
					occurrences.extend(single);
					found.partial |= reaches;
				}
				None => {
					// Free-busy loses nothing by a series that takes no time.
					// A rule that cannot be read is not its first occurrence.
					let busy = member.takes_time()
						|| following
							.iter()
							.any(|change| object.member(change.member).takes_time());
					if busy && reaches {
						return Err(Stop::Unsupported);
					}
				}
			}
		}
	}

	let occurrences = occurrences.into_iter().map(|local| (local, None));
	for (local, length) in occurrences.chain(periods) {
		let (first, end) = match length {
			Some(length) => {
				let (first, last) = shape.zone.to_utc(local);
				(first, last.saturating_add(length))
			}
			None => shape.at(local),
		};
		if excluded.contains(&first) || excluded_days.contains(&local.div_euclid(DAY)) {
			continue;
		}
		let change = following.partition_point(|change| change.at < first);
		let instance = match change.checked_sub(1).map(|last| &following[last]) {
			Some(change) => {
				let moved = first.saturating_add(change.shift);
				Instance {
					start: moved,
					end: moved.saturating_add(change.length),
					member: change.member,
				}
			}
			None => Instance {
				start: first,
				end,
				member: index,
			},
		};
		found.instances.push(instance);
	}
	Ok(found)
}

#[cfg(test)]
mod tests {
	use super::*;

	/// The instants of an event of Madrid that starts at `start` and lasts
	/// `duration`.
	fn span(start: &str, duration: &str) -> (i64, i64) {
		let mut event = Timing::default();
		event.apply("DTSTART", "TZID=Europe/Madrid", start);
		event.apply("DURATION", "", duration);
		let floating = Arc::default();
		let mut context = Context {
			resolver: &mut Resolver::default(),
			blocks: &mut Blocks::default(),
			floating: &floating,
			cancel: None,
		};
		let window = (at("20270101T000000Z"), at("20280101T000000Z"));
		let object = Object::new(vec![event]);
		let found = instances(&object, 0, window, true, &mut context, &mut 1_000).expect("work");
		(found.instances[0].start, found.instances[0].end)
	}

	fn at(value: &str) -> i64 {
		rrule::parse_datetime(value).expect("datetime")
	}

	#[cfg(unix)]
	#[test]
	fn nominal_duration_crosses_dst() {
		// The day of the change has 23 hours in spring and 25 in autumn.
		for (start, duration, end) in [
			("20270327T120000", "P1D", "20270328T100000Z"),
			("20271030T120000", "P1D", "20271031T110000Z"),
			("20270327T120000", "P1W", "20270403T100000Z"),
			// The day first, then the hours.
			("20270327T120000", "P1DT2H", "20270328T120000Z"),
			("20271030T120000", "P1DT2H", "20271031T130000Z"),
			("20270327T120000", "P1DT1H", "20270328T110000Z"),
		] {
			assert_eq!(span(start, duration).1, at(end), "{start} {duration}");
		}
		for start in ["20270327T120000", "20271030T120000"] {
			let (from, to) = span(start, "PT24H");
			assert_eq!(to - from, DAY, "{start}");
		}
	}
}
