//! The POSIX `TZ` rule at the end of a TZif file: the offsets of every year
//! after its last listed change.

use crate::webdav::rrule::{civil_from_secs, days_from_civil};

use super::DAY;

/// A standard offset and, for a zone with daylight saving, its offset and the
/// days of each year it starts and ends.
#[derive(Debug)]
pub(super) struct Posix {
	standard: i64,
	daylight: Option<(i64, When, When)>,
}

#[derive(Debug)]
struct When {
	day: Day,
	/// Seconds after local midnight.
	time: i64,
}

#[derive(Debug)]
enum Day {
	/// `Jn`: day 1 to 365, never counting 29 February.
	Julian(i64),
	/// `n`: day 0 to 365.
	Zero(i64),
	/// `Mm.w.d`: the `w`-th weekday `d` of month `m`, 5 being the last.
	Weekday { month: i64, week: i64, weekday: i64 },
}

/// Parse `std offset [dst [offset] , start [/time] , end [/time]]`.
pub(super) fn parse(text: &str) -> Option<Posix> {
	let mut rest = text;
	skip_name(&mut rest)?;
	// POSIX counts offsets west of UTC.
	let standard = -offset(&mut rest)?;
	if rest.is_empty() {
		return Some(Posix {
			standard,
			daylight: None,
		});
	}
	skip_name(&mut rest)?;
	let summer = if rest.starts_with(',') {
		standard + 3600
	} else {
		-offset(&mut rest)?
	};
	let (from, to) = rest.strip_prefix(',')?.split_once(',')?;
	Some(Posix {
		standard,
		daylight: Some((summer, When::parse(from)?, When::parse(to)?)),
	})
}

fn skip_name(rest: &mut &str) -> Option<()> {
	if let Some(quoted) = rest.strip_prefix('<') {
		let end = quoted.find('>')?;
		*rest = &quoted[end + 1..];
	} else {
		let end = rest
			.find(|c: char| !c.is_ascii_alphabetic())
			.unwrap_or(rest.len());
		if end == 0 {
			return None;
		}
		*rest = &rest[end..];
	}
	Some(())
}

fn offset(rest: &mut &str) -> Option<i64> {
	let end = rest
		.find(|c: char| !(c.is_ascii_digit() || matches!(c, '+' | '-' | ':')))
		.unwrap_or(rest.len());
	let (head, tail) = rest.split_at(end);
	*rest = tail;
	seconds(head)
}

/// `[+-]hh[:mm[:ss]]` in seconds, with up to 167 hours.
fn seconds(text: &str) -> Option<i64> {
	let (sign, digits) = match text.as_bytes().first()? {
		b'-' => (-1, &text[1..]),
		b'+' => (1, &text[1..]),
		_ => (1, text),
	};
	let mut total = 0;
	let mut unit = 3600;
	for part in digits.split(':') {
		let value: i64 = part.parse().ok().filter(|n| (0..=167).contains(n))?;
		if unit == 0 {
			return None;
		}
		total += value * unit;
		unit /= 60;
	}
	Some(sign * total)
}

impl When {
	fn parse(text: &str) -> Option<Self> {
		let (day, time) = match text.split_once('/') {
			Some((day, time)) => (day, seconds(time)?),
			None => (text, 2 * 3600),
		};
		let number = |text: &str, low: i64, high: i64| {
			text.parse().ok().filter(|n: &i64| (low..=high).contains(n))
		};
		let day = if let Some(month) = day.strip_prefix('M') {
			let mut parts = month.split('.');
			Day::Weekday {
				month: number(parts.next()?, 1, 12)?,
				week: number(parts.next()?, 1, 5)?,
				weekday: number(parts.next()?, 0, 6)?,
			}
		} else if let Some(julian) = day.strip_prefix('J') {
			Day::Julian(number(julian, 1, 365)?)
		} else {
			Day::Zero(number(day, 0, 365)?)
		};
		Some(Self { day, time })
	}

	/// The wall-clock time of the change in `year`.
	fn local(&self, year: i64) -> i64 {
		let new_year = days_from_civil(year, 1, 1);
		let day = match self.day {
			Day::Julian(n) => {
				let leap = days_from_civil(year, 3, 1) - days_from_civil(year, 2, 1) == 29;
				new_year + n - 1 + i64::from(leap && n >= 60)
			}
			Day::Zero(n) => new_year + n,
			Day::Weekday {
				month,
				week,
				weekday,
			} => {
				let first = days_from_civil(year, month, 1);
				let next = if month == 12 {
					days_from_civil(year + 1, 1, 1)
				} else {
					days_from_civil(year, month + 1, 1)
				};
				// Counted from Sunday; 1970-01-01 was a Thursday.
				let day = first + (weekday - (first + 4)).rem_euclid(7) + (week - 1) * 7;
				if day >= next { day - 7 } else { day }
			}
		};
		day.saturating_mul(DAY).saturating_add(self.time)
	}
}

impl Posix {
	/// The offset east of UTC at the instant `at`.
	pub(super) fn offset_at(&self, at: i64) -> i64 {
		let Some((summer, from, to)) = &self.daylight else {
			return self.standard;
		};
		let year = civil_from_secs(at.saturating_add(self.standard)).0;
		let starts = from.local(year).saturating_sub(self.standard);
		let ends = to.local(year).saturating_sub(*summer);
		let inside = if starts < ends {
			at >= starts && at < ends
		} else {
			// South of the equator the summer spans the new year.
			at >= starts || at < ends
		};
		if inside { *summer } else { self.standard }
	}
}
