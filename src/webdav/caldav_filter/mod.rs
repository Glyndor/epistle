//! `calendar-query` filter parsing and matching (RFC 4791 §9.7).
//!
//! The filter is one `comp-filter` named `VCALENDAR` whose children are
//! `comp-filter` elements for the top-level components (`VEVENT`, `VTODO`,
//! ...). Every child must match (RFC 4791 §9.7.1). A component filter holds
//! either `is-not-defined` or an optional `time-range` plus `prop-filter`
//! elements; a prop-filter holds either `is-not-defined` or one
//! `text-match`.
//!
//! `time-range` (§9.9) may be open at either end and is matched against
//! every occurrence of a recurring component, through the same series
//! expansion and time zones free-busy uses, with the component's length
//! taken from `DTEND`, `DUE` or `DURATION` (an all-day `DTSTART` lasts a
//! day). It is honoured on `VEVENT` and `VTODO` only.
//!
//! The search of one object is bounded: every component it visits and every
//! recurrence step it expands share the budget of [`MAX_QUERY_WORK`], so a
//! file with many series cannot multiply the bound. An object that exhausts
//! it is not answered as a non-match, because a series that was not expanded
//! may still hold an occurrence inside the window: the caller is told the
//! object could not be searched.
//!
//! Anything else (a nested comp-filter such as `VALARM`, a `param-filter`,
//! a time-range on a property, a bound that does not parse) is refused with
//! `403` and `CALDAV:supported-filter`, never silently dropped: a client
//! that gets an unfiltered answer to a filtered query would show the wrong
//! calendar.

use crate::webdav::work::{self, Refused};
use std::sync::Arc;

use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};

use super::caldav_filter_xml::{Element, children, elements, tag_attr, unescape};
use super::rrule;
use super::series::{Context, Object};
use super::tz::Blocks;

mod overlap;
mod search;
pub(crate) use search::{Search, Times, search};

/// `403 Forbidden` with the `CALDAV:supported-filter` precondition.
pub fn unsupported_filter_response() -> Response {
	(
		StatusCode::FORBIDDEN,
		[(header::CONTENT_TYPE, "application/xml; charset=utf-8")],
		concat!(
			"<?xml version=\"1.0\" encoding=\"utf-8\"?>\n",
			"<D:error xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\">\n",
			"  <C:supported-filter/>\n",
			"</D:error>\n",
		),
	)
		.into_response()
}

/// A parsed `calendar-query` filter: the component filters under
/// `VCALENDAR`, all of which must match. Empty matches every object.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CalendarQueryFilter {
	/// The comp-filters under `VCALENDAR`, in document order.
	pub components: Vec<CompFilter>,
}

/// One top-level `comp-filter`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CompFilter {
	/// The component name, uppercased (`VEVENT`, `VTODO`, ...).
	pub name: String,
	/// The `time-range`, when present.
	pub time_range: Option<TimeRange>,
	/// The `prop-filter` children; every one must match.
	pub prop_filters: Vec<PropFilter>,
	/// `is-not-defined`: the object matches only without this component.
	pub is_not_defined: bool,
}

/// A `time-range` in epoch seconds. A missing `start` is `i64::MIN` and a
/// missing `end` is `i64::MAX`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeRange {
	/// Inclusive lower bound.
	pub start: i64,
	/// Exclusive upper bound.
	pub end: i64,
}

/// One `prop-filter` of a component filter.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PropFilter {
	/// The property name, uppercased (`SUMMARY`, `ATTENDEE`, ...).
	pub name: String,
	/// The `text-match`, when present.
	pub text_match: Option<TextMatch>,
	/// `is-not-defined`: matches only when the property is absent.
	pub is_not_defined: bool,
}

/// A `text-match` (RFC 4791 §9.7.5, RFC 6352 §10.5.4).
#[derive(Debug, Default, PartialEq, Eq, Clone)]
pub struct TextMatch {
	/// The text compared against the property value.
	pub text: String,
	/// `contains` (default), `equals`, `starts-with` or `ends-with`.
	pub match_type: String,
	/// `i;unicode-casemap` (default) or `i;octet`.
	pub collation: String,
	/// Inverts the result.
	pub negate_condition: bool,
}

/// The filter uses an element or value outside the supported subset.
#[derive(Debug)]
pub struct Unsupported;

/// Parse the `<C:filter>` of a `calendar-query` body. A body without a
/// filter element matches every object.
pub fn parse(body: &str) -> Result<CalendarQueryFilter, Unsupported> {
	let filters = elements(body, "filter").ok_or(Unsupported)?;
	let filter = match filters.as_slice() {
		[] => return Ok(CalendarQueryFilter::default()),
		[only] => only,
		_ => return Err(Unsupported),
	};
	let root = match only_children(filter, &["comp-filter"])?.as_slice() {
		[(_, root)] => *root,
		_ => return Err(Unsupported),
	};
	if !tag_attr(root.tag, "name").is_some_and(|name| name.eq_ignore_ascii_case("VCALENDAR")) {
		return Err(Unsupported);
	}
	// The limits are checked as the components are read, so a filter over
	// them is refused before the rest of it is parsed.
	let children = only_children(&root, &["comp-filter"])?;
	if children.len() > MAX_FILTER_COMPONENTS {
		return Err(Unsupported);
	}
	let mut components = Vec::with_capacity(children.len());
	let mut properties = 0usize;
	for (_, element) in &children {
		let component = comp_filter(element)?;
		properties += component.prop_filters.len();
		if properties > MAX_FILTER_PROPERTIES {
			return Err(Unsupported);
		}
		components.push(component);
	}
	Ok(CalendarQueryFilter { components })
}

/// The direct children of `element`, refusing any whose local name is not
/// in `allowed`.
fn only_children<'a>(
	element: &Element<'a>,
	allowed: &[&str],
) -> Result<Vec<(String, Element<'a>)>, Unsupported> {
	let found = children(element.inner).ok_or(Unsupported)?;
	if found
		.iter()
		.any(|(name, _)| !allowed.contains(&name.as_str()))
	{
		return Err(Unsupported);
	}
	Ok(found)
}

fn name_of(element: &Element<'_>) -> Result<String, Unsupported> {
	tag_attr(element.tag, "name")
		.map(|name| name.trim().to_ascii_uppercase())
		.filter(|name| !name.is_empty())
		.ok_or(Unsupported)
}

fn comp_filter(element: &Element<'_>) -> Result<CompFilter, Unsupported> {
	let mut filter = CompFilter {
		name: name_of(element)?,
		..CompFilter::default()
	};
	for (child, inner) in only_children(element, &["is-not-defined", "time-range", "prop-filter"])?
	{
		match child.as_str() {
			"is-not-defined" => filter.is_not_defined = true,
			"time-range" if filter.time_range.is_none() => {
				if !matches!(filter.name.as_str(), "VEVENT" | "VTODO") {
					return Err(Unsupported);
				}
				filter.time_range = Some(time_range(&inner)?);
			}
			"prop-filter" => filter.prop_filters.push(prop_filter(&inner)?),
			_ => return Err(Unsupported),
		}
	}
	let refined = filter.time_range.is_some() || !filter.prop_filters.is_empty();
	if filter.is_not_defined && refined {
		return Err(Unsupported);
	}
	Ok(filter)
}

fn time_range(element: &Element<'_>) -> Result<TimeRange, Unsupported> {
	let bound = |name: &str, open: i64| match tag_attr(element.tag, name) {
		None => Ok(open),
		Some(value) => rrule::parse_datetime(&value).ok_or(Unsupported),
	};
	if tag_attr(element.tag, "start").is_none() && tag_attr(element.tag, "end").is_none() {
		return Err(Unsupported);
	}
	let range = TimeRange {
		start: bound("start", i64::MIN)?,
		end: bound("end", i64::MAX)?,
	};
	if range.end <= range.start {
		return Err(Unsupported);
	}
	Ok(range)
}

fn prop_filter(element: &Element<'_>) -> Result<PropFilter, Unsupported> {
	let mut filter = PropFilter {
		name: name_of(element)?,
		..PropFilter::default()
	};
	for (child, inner) in only_children(element, &["is-not-defined", "text-match"])? {
		if child == "is-not-defined" && !filter.is_not_defined {
			filter.is_not_defined = true;
		} else if child == "text-match" && filter.text_match.is_none() {
			filter.text_match = Some(text_match(inner.tag, inner.inner).ok_or(Unsupported)?);
		} else {
			return Err(Unsupported);
		}
	}
	if filter.is_not_defined && filter.text_match.is_some() {
		return Err(Unsupported);
	}
	Ok(filter)
}

/// The most work one `calendar-query` object may cost: the components it
/// visits plus the recurrence steps its series expand. Every component of the
/// object and every expansion it runs share this one budget, so a file with
/// many series cannot multiply the bound.
pub const MAX_QUERY_WORK: usize = 100_000;

/// The most work one whole `calendar-query` request may cost, summed over
/// every object it searches. [`MAX_QUERY_WORK`] bounds one object, so on its
/// own a collection of many objects multiplies it; this is the share the
/// request as a whole draws from.
pub const MAX_REQUEST_WORK: usize = 2_000_000;

/// The bytes of stored objects one whole `calendar-query` or
/// `addressbook-query` may read, summed over the collection. The bytes read
/// have an allowance of their own, not a share of [`MAX_REQUEST_WORK`]: an
/// ordinary collection (20,000 objects of 2 KiB) is listed whole.
pub const MAX_REQUEST_READ_BYTES: usize = 256 * 1024 * 1024;

/// The most `comp-filter` children a filter may name under `VCALENDAR`. A
/// filter over the limit is refused with `supported-filter`.
pub const MAX_FILTER_COMPONENTS: usize = 32;

/// The most `prop-filter` elements a filter may name, in all of its component
/// filters together. A calendar prop-filter holds at most one `text-match`, so
/// this bounds the text-matches of a calendar filter as well.
pub const MAX_FILTER_PROPERTIES: usize = 64;

/// The search could not tell whether the object matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TooMuchWork {
	/// The units ran out.
	Budget,
	/// The object holds more property lines than its bound, whatever units are left.
	Object,
}

/// What the search of one component concluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
	/// The component matches.
	Matched,
	/// The component does not match, and the search was complete.
	No,
	/// The search ran out of work before it could tell.
	Unknown,
}

/// Run [`matches_within`] or the CardDAV equivalent `search` over the object
/// `bytes` on the blocking pool, under `granted` units, so that matching does
/// not hold an async worker. The bytes come back with the answer and with
/// what the search spent, so the caller can still return the object. A search
/// that panics answers [`TooMuchWork::Object`].
pub(super) async fn search_off_workers<T: Send + Sync + 'static>(
	filter: Arc<T>,
	bytes: Vec<u8>,
	granted: usize,
	search: fn(&T, &str, &mut usize) -> Result<bool, TooMuchWork>,
) -> Result<(Result<bool, TooMuchWork>, usize, Vec<u8>), Refused> {
	let searched = work::blocking(move || {
		let (verdict, spent) = {
			let text = String::from_utf8_lossy(&bytes);
			let mut left = granted;
			let verdict = search(&filter, &text, &mut left);
			(verdict, granted - left)
		};
		(verdict, spent, bytes)
	})
	.await;
	match searched {
		Err(Refused::Failed) => Ok((Err(TooMuchWork::Object), 0, Vec::new())),
		answer => answer,
	}
}

/// Whether the object matches the filter.
///
/// The work of every component and every recurrence expansion of the object
/// shares one budget, [`MAX_QUERY_WORK`]. `Err(TooMuchWork::Budget)` means the
/// search ran out of work before it could tell, so the answer is not "no
/// match": the caller has to say the object could not be searched, because a
/// series that was not expanded may still hold an occurrence inside the
/// window. `Err(TooMuchWork::Object)` means the object holds more property
/// lines than its bound.
pub fn matches(filter: &CalendarQueryFilter, ics: &str) -> Result<bool, TooMuchWork> {
	let mut left = MAX_QUERY_WORK;
	matches_within(filter, ics, &mut left)
}

/// [`matches()`] under the budget `left` instead of a fresh [`MAX_QUERY_WORK`]:
/// what the search spends is taken out of `left`, so a caller that searches
/// many objects can make them share one bound.
pub fn matches_within(
	filter: &CalendarQueryFilter,
	ics: &str,
	left: &mut usize,
) -> Result<bool, TooMuchWork> {
	matches_in(filter, ics, left, &mut Times::default())
}

/// [`matches_within`] with the times of the object read as `times` says.
fn matches_in(
	filter: &CalendarQueryFilter,
	ics: &str,
	left: &mut usize,
	times: &mut Times,
) -> Result<bool, TooMuchWork> {
	if filter.components.is_empty() {
		return Ok(true);
	}
	let (components, truncated) = super::caldav_filter_ical::top_level(ics);
	if truncated {
		// Part of the object is unseen, so it cannot be judged.
		return Err(TooMuchWork::Object);
	}
	// Only a time-range needs to know when the components happen.
	let timed = filter.components.iter().any(|c| c.time_range.is_some());
	let (object, mut blocks) = if timed {
		let timings = components.iter().map(|comp| comp.timing()).collect();
		(Object::new(timings), Blocks::read(ics))
	} else {
		(Object::new(Vec::new()), Blocks::default())
	};
	let mut seen = overlap::Seen::default();
	for comp_filter in &filter.components {
		if let Some(range) = comp_filter.time_range {
			times.resolver.cover(range.start, range.end);
		}
		let mut matched = false;
		let mut unknown = false;
		// Every component of the object is looked at, those of another name too.
		for (index, comp) in components.iter().enumerate() {
			*left = left.checked_sub(1).ok_or(TooMuchWork::Budget)?;
			if comp.name != comp_filter.name {
				continue;
			}
			if comp_filter.is_not_defined {
				// The object holds such a component, so it cannot be absent.
				return Ok(false);
			}
			let mut context = Context {
				resolver: &mut times.resolver,
				blocks: &mut blocks,
				floating: &times.floating,
				cancel: None,
			};
			let placed = (&object, index, &mut context, &mut seen);
			match component_matches(comp_filter, comp, placed, left)? {
				Verdict::Matched => {
					matched = true;
					break;
				}
				Verdict::No => {}
				Verdict::Unknown => unknown = true,
			}
		}
		if comp_filter.is_not_defined {
			// No component of that name: the object matches without it.
			continue;
		}
		if matched {
			continue;
		}
		if unknown {
			return Err(TooMuchWork::Budget);
		}
		return Ok(false);
	}
	Ok(true)
}

/// Search one component against one comp-filter.
///
/// The property filters decide the component on their own and cost little, so
/// they are read first: a component that fails them needs no recurrence
/// expansion, and the work budget is left for the series that can still
/// match.
fn component_matches(
	filter: &CompFilter,
	comp: &super::caldav_filter_ical::Component,
	(object, index, context, seen): (&Object, usize, &mut Context<'_>, &mut overlap::Seen),
	left: &mut usize,
) -> Result<Verdict, TooMuchWork> {
	if !prop_filters_pass(filter, comp, left)? {
		return Ok(Verdict::No);
	}
	let Some(range) = filter.time_range else {
		return Ok(Verdict::Matched);
	};
	let todo = comp.name == "VTODO";
	Ok(overlap::overlaps(
		object, index, todo, range, context, seen, left,
	))
}

/// Whether every prop-filter of the filter accepts the component. Each value
/// that a prop-filter reads is paid for from `left`.
fn prop_filters_pass(
	filter: &CompFilter,
	comp: &super::caldav_filter_ical::Component,
	left: &mut usize,
) -> Result<bool, TooMuchWork> {
	for prop_filter in &filter.prop_filters {
		if !prop_filter_passes(prop_filter, comp, left)? {
			return Ok(false);
		}
	}
	Ok(true)
}

/// Whether one prop-filter accepts the component. `is-not-defined` holds only
/// when the property is absent; a `text-match` holds when one value passes it;
/// a bare prop-filter holds when the property is present. The filter reads
/// every property line of the component, whatever its name, and is charged
/// for all of them.
fn prop_filter_passes(
	filter: &PropFilter,
	comp: &super::caldav_filter_ical::Component,
	left: &mut usize,
) -> Result<bool, TooMuchWork> {
	*left = left
		.checked_sub(comp.property_count())
		.ok_or(TooMuchWork::Budget)?;
	let needle = match &filter.text_match {
		Some(tm) => {
			// The needle is lowered again for every component, and that reads
			// all of it: one unit per 256 bytes, as a comparison pays.
			*left = left
				.checked_sub(tm.text.len() / 256)
				.ok_or(TooMuchWork::Budget)?;
			folded_needle(tm)
		}
		None => String::new(),
	};
	for value in comp.values(&filter.name) {
		*left = left
			.checked_sub(comparison_charge(value.len(), needle.len()))
			.ok_or(TooMuchWork::Budget)?;
		if filter.is_not_defined {
			return Ok(false);
		}
		match &filter.text_match {
			Some(tm) if !text_passes_with(value, &needle, tm) => {}
			_ => return Ok(true),
		}
	}
	Ok(filter.is_not_defined)
}

/// The work one comparison of a property value against a needle costs: one
/// unit, plus one unit per 256 bytes of the two, so a megabyte value is paid
/// for in full before it is compared.
pub(super) fn comparison_charge(value_len: usize, needle_len: usize) -> usize {
	1 + (value_len + needle_len) / 256
}

/// Apply a `text-match` to a property value, with the needle already folded
/// by [`folded_needle`] so that a filter comparing many values lowers its
/// needle once, not per value. The two collations (`i;unicode-casemap` and
/// `i;octet`) and the four match-types (`contains`, `equals`, `starts-with`,
/// `ends-with`) are honoured, and `negate-condition` inverts the result.
pub(super) fn text_passes_with(value: &str, needle: &str, tm: &TextMatch) -> bool {
	text_hits_with(value, needle, tm) != tm.negate_condition
}

/// The needle of a `text-match` as it is compared: lower-cased, except under
/// `i;octet`.
pub(super) fn folded_needle(tm: &TextMatch) -> String {
	if tm.collation == "i;octet" {
		tm.text.clone()
	} else {
		tm.text.to_lowercase()
	}
}

/// The positive half of a `text-match`: the collation and match-type applied
/// to `value` against a folded `needle`, ignoring `negate-condition`. CardDAV
/// negates once per property rather than once per value, so it needs this form.
pub(super) fn text_hits_with(value: &str, needle: &str, tm: &TextMatch) -> bool {
	let lowered;
	let value = if tm.collation == "i;octet" {
		value
	} else {
		lowered = value.to_lowercase();
		lowered.as_str()
	};
	match tm.match_type.as_str() {
		"equals" => value == needle,
		"starts-with" => value.starts_with(needle),
		"ends-with" => value.ends_with(needle),
		_ => value.contains(needle),
	}
}

/// Build a [`TextMatch`] from a `text-match` element: `tag` is its opening
/// tag (attributes included) and `inner` its text. `None` for a collation,
/// match-type or `negate-condition` value outside what RFC 4791 and RFC 6352
/// define, which the caller answers with `supported-filter`.
pub fn text_match(tag: &str, inner: &str) -> Option<TextMatch> {
	let collation = tag_attr(tag, "collation").unwrap_or_else(|| "i;unicode-casemap".to_string());
	if collation != "i;unicode-casemap" && collation != "i;octet" {
		return None;
	}
	let match_type = tag_attr(tag, "match-type").unwrap_or_else(|| "contains".to_string());
	if !matches!(
		match_type.as_str(),
		"contains" | "equals" | "starts-with" | "ends-with"
	) {
		return None;
	}
	let negate_condition = match tag_attr(tag, "negate-condition").as_deref() {
		None | Some("no") | Some("false") => false,
		Some("yes") | Some("true") => true,
		Some(_) => return None,
	};
	Some(TextMatch {
		text: unescape(inner.trim()),
		match_type,
		collation,
		negate_condition,
	})
}

#[cfg(test)]
mod tests;
