//! RFC 5322 date parsing for the Sieve `date` and `currentdate` tests (RFC 5260).
//!
//! A date-time is an instant with the offset it is written in. A date-part is
//! read from that instant in the zone the test names with `:zone`; without it,
//! the zone the date was written in (a header's own offset, UTC for the clock).

use super::ast::Argument;

const SECONDS_PER_DAY: i64 = 86_400;
/// The Modified Julian Day of 1970-01-01 (RFC 5260 counts from 1858-11-17).
const MJD_OF_EPOCH: i64 = 40_587;
/// 1970-01-01 was a Thursday, and weekday 0 is Sunday.
const THURSDAY: i64 = 4;
const WEEKDAY_NAMES: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTH_NAMES: [&str; 12] = [
	"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// An instant, and the offset (minutes east of UTC) it is written in.
#[derive(Clone, Copy)]
struct Moment {
	/// Seconds since 1970-01-01T00:00:00Z.
	unix: i64,
	/// The offset the moment is written in, minutes east of UTC.
	offset: i32,
}

/// The wall clock of a moment in one offset.
struct Wall {
	year: i64,
	month: i64,
	day: i64,
	hour: i64,
	minute: i64,
	second: i64,
	/// Days since 1970-01-01 of the local date.
	days: i64,
	offset: i32,
}

/// Extract a date-part from an RFC 5322 date header value, read in `zone`
/// (minutes east of UTC) or in the offset the header was written in, or `None`
/// if the value cannot be parsed or the part is not one the interpreter renders.
pub(super) fn extract_part(header_value: &str, part: &str, zone: Option<i32>) -> Option<String> {
	let (year, month, day, hour, minute, second, offset) = parse(header_value)?;
	let local =
		days_from_civil(year, month, day) * SECONDS_PER_DAY + hour * 3600 + minute * 60 + second;
	let moment = Moment {
		unix: local - i64::from(offset) * 60,
		offset,
	};
	part_of(moment, zone, part)
}

/// Extract a date-part from a Unix timestamp, in UTC or in `zone` (Sieve
/// `currentdate`).
pub(super) fn extract_part_from_unix(now: u64, part: &str, zone: Option<i32>) -> Option<String> {
	let unix = i64::try_from(now).ok()?;
	part_of(Moment { unix, offset: 0 }, zone, part)
}

/// Whether `part` is a date-part the interpreter renders.
pub(super) fn is_part(part: &str) -> bool {
	part_of(Moment { unix: 0, offset: 0 }, None, part).is_some()
}

/// The zone a `date` or `currentdate` test names with `:zone`: `None` when it
/// names none (or `:originalzone`), the offset otherwise. `Err` when `:zone`
/// holds no offset.
pub(super) fn zone_arg(args: &[Argument]) -> Result<Option<i32>, ()> {
	let Some(at) = args
		.iter()
		.position(|arg| matches!(arg, Argument::Tag(tag) if tag == "zone"))
	else {
		return Ok(None);
	};
	match args.get(at + 1) {
		Some(Argument::Str(text)) => signed_offset(text).map(Some).ok_or(()),
		_ => Err(()),
	}
}

/// A zone offset as RFC 5260 writes it, `+hhmm` or `-hhmm`, in minutes east of
/// UTC.
pub(super) fn signed_offset(text: &str) -> Option<i32> {
	let bytes = text.as_bytes();
	if bytes.len() != 5 || !matches!(bytes[0], b'+' | b'-') {
		return None;
	}
	if !bytes[1..].iter().all(u8::is_ascii_digit) {
		return None;
	}
	let hours: i32 = text[1..3].parse().ok()?;
	let minutes: i32 = text[3..5].parse().ok()?;
	if hours > 23 || minutes > 59 {
		return None;
	}
	let total = hours * 60 + minutes;
	Some(if bytes[0] == b'-' { -total } else { total })
}

/// Render the date-part `part` of `moment`, read in `zone` or in the moment's
/// own offset.
fn part_of(moment: Moment, zone: Option<i32>, part: &str) -> Option<String> {
	let wall = wall(moment, zone.unwrap_or(moment.offset));
	let weekday = (wall.days + THURSDAY).rem_euclid(7) as usize;
	let (year, month, day) = (wall.year, wall.month, wall.day);
	let (hour, minute, second) = (wall.hour, wall.minute, wall.second);
	let zone_text = offset_text(wall.offset, false);
	Some(match part.to_ascii_lowercase().as_str() {
		"year" => format!("{year:04}"),
		"month" => format!("{month:02}"),
		"day" => format!("{day:02}"),
		"hour" => format!("{hour:02}"),
		"minute" => format!("{minute:02}"),
		"second" => format!("{second:02}"),
		"date" => format!("{year:04}-{month:02}-{day:02}"),
		"time" => format!("{hour:02}:{minute:02}:{second:02}"),
		"julian" => (wall.days + MJD_OF_EPOCH).to_string(),
		"weekday" => weekday.to_string(),
		"zone" => zone_text,
		"iso8601" => {
			let zone = if wall.offset == 0 {
				"Z".to_string()
			} else {
				offset_text(wall.offset, true)
			};
			format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}{zone}")
		}
		"std11" => format!(
			"{}, {day:02} {} {year:04} {hour:02}:{minute:02}:{second:02} {zone_text}",
			WEEKDAY_NAMES[weekday],
			MONTH_NAMES[(month - 1) as usize],
		),
		_ => return None,
	})
}

/// The wall clock of `moment` in the offset `offset` (minutes east of UTC).
fn wall(moment: Moment, offset: i32) -> Wall {
	let local = moment.unix + i64::from(offset) * 60;
	let days = local.div_euclid(SECONDS_PER_DAY);
	let seconds = local.rem_euclid(SECONDS_PER_DAY);
	let (year, month, day) = civil_from_days(days);
	Wall {
		year,
		month,
		day,
		hour: seconds / 3600,
		minute: seconds % 3600 / 60,
		second: seconds % 60,
		days,
		offset,
	}
}

/// `+hhmm` or `-hhmm` (with a colon between the hours and the minutes when
/// `colon` is set). Zero is written with a positive sign.
fn offset_text(offset: i32, colon: bool) -> String {
	let sign = if offset < 0 { '-' } else { '+' };
	let magnitude = offset.abs();
	let separator = if colon { ":" } else { "" };
	format!(
		"{sign}{:02}{separator}{:02}",
		magnitude / 60,
		magnitude % 60
	)
}

/// Civil date (proleptic Gregorian) of a day count from 1970-01-01 (Howard
/// Hinnant's algorithm).
fn civil_from_days(days: i64) -> (i64, i64, i64) {
	let z = days + 719_468;
	let era = z.div_euclid(146_097);
	let doe = z - era * 146_097;
	let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
	let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
	let mp = (5 * doy + 2) / 153;
	let day = doy - (153 * mp + 2) / 5 + 1;
	let month = if mp < 10 { mp + 3 } else { mp - 9 };
	let year = yoe + era * 400 + i64::from(month <= 2);
	(year, month, day)
}

/// Day count from 1970-01-01 of a civil date (the inverse of
/// [`civil_from_days`]).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
	let y = if month <= 2 { year - 1 } else { year };
	let era = y.div_euclid(400);
	let yoe = y - era * 400;
	let mp = if month > 2 { month - 3 } else { month + 9 };
	let doy = (153 * mp + 2) / 5 + day - 1;
	let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
	era * 146_097 + doe - 719_468
}

/// Parse `[Day, ]D Mon YYYY HH:MM[:SS] [zone]` into its numeric components and
/// the offset of its zone (0 when it names none it knows).
fn parse(value: &str) -> Option<(i64, i64, i64, i64, i64, i64, i32)> {
	let mut tokens = value.split_whitespace().peekable();
	// Skip an optional `Day,` day-of-week prefix.
	if tokens.peek().is_some_and(|t| t.ends_with(',')) {
		tokens.next();
	}
	let day: u32 = tokens.next()?.parse().ok()?;
	let month = month_number(tokens.next()?)?;
	let year: u32 = tokens.next()?.parse().ok()?;
	let mut time = tokens.next()?.split(':');
	let hour: u32 = time.next()?.parse().ok()?;
	let minute: u32 = time.next()?.parse().ok()?;
	let second: u32 = time.next().unwrap_or("0").parse().ok()?;
	let offset = tokens.next().and_then(named_offset).unwrap_or(0);
	(day <= 31 && month <= 12 && hour < 24 && minute < 60 && second < 61).then_some((
		i64::from(year),
		i64::from(month),
		i64::from(day),
		i64::from(hour),
		i64::from(minute),
		i64::from(second),
		offset,
	))
}

/// The offset of a header's zone token: a numeric offset, or one of the zone
/// names RFC 5322 keeps.
fn named_offset(token: &str) -> Option<i32> {
	if let Some(minutes) = signed_offset(token) {
		return Some(minutes);
	}
	Some(match token.to_ascii_uppercase().as_str() {
		"UT" | "UTC" | "GMT" | "Z" => 0,
		"EST" => -300,
		"EDT" => -240,
		"CST" => -360,
		"CDT" => -300,
		"MST" => -420,
		"MDT" => -360,
		"PST" => -480,
		"PDT" => -420,
		_ => return None,
	})
}

fn month_number(name: &str) -> Option<u32> {
	let key = name.get(..3)?.to_ascii_lowercase();
	MONTH_NAMES
		.iter()
		.position(|m| m.to_ascii_lowercase() == key)
		.map(|i| i as u32 + 1)
}

#[cfg(test)]
mod tests;
