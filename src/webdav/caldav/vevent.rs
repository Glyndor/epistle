//! The VEVENT components the free-busy scan reads, and iCalendar line
//! unfolding.

use crate::webdav::caldav_filter_ical::parse_line;
use crate::webdav::series::Timing;

/// When each `VEVENT` of an iCalendar object happens, after unfolding
/// continuation lines (RFC 5545 §3.1). The lines of a nested component such as
/// `VALARM` are not the event's.
pub(in crate::webdav) fn vevents(ics: &str) -> Vec<Timing> {
	let unfolded = unfold(ics);
	let mut out = Vec::new();
	let mut current: Option<Timing> = None;
	let mut nested = 0usize;
	for line in unfolded.lines() {
		let line = line.trim_end_matches('\r');
		if line.eq_ignore_ascii_case("BEGIN:VEVENT") {
			out.extend(current.take());
			current = Some(Timing::default());
			nested = 0;
			continue;
		}
		let Some(event) = current.as_mut() else {
			continue;
		};
		let Some(property) = parse_line(line) else {
			continue;
		};
		match property.name.as_str() {
			"BEGIN" => nested += 1,
			"END" if nested > 0 => nested -= 1,
			"END" => out.extend(current.take()),
			_ if nested > 0 => {}
			name => event.apply(name, &property.params, &property.value),
		}
	}
	out
}

/// Unfold iCalendar content lines (RFC 5545 §3.1): a line beginning with a
/// space or tab is a continuation of the previous line. Returns a string with
/// continuations joined.
pub fn unfold(ics: &str) -> String {
	let mut out = String::with_capacity(ics.len());
	for line in ics.split('\n') {
		let line = line.strip_suffix('\r').unwrap_or(line);
		if let Some(rest) = line.strip_prefix(' ').or_else(|| line.strip_prefix('\t')) {
			out.push_str(rest);
		} else {
			if !out.is_empty() {
				out.push('\n');
			}
			out.push_str(line);
		}
	}
	out
}
