//! The iCalendar side of the `calendar-query` filter: the top-level
//! components of an object with their properties.

use super::series::Timing;

const DAY: i64 = 86_400;

/// One property line: name (uppercased, no parameters), parameters, value.
pub(super) struct Property {
	pub(super) name: String,
	pub(super) params: String,
	pub(super) value: String,
}

/// A component directly under `VCALENDAR` (`VEVENT`, `VTODO`, ...). Lines of
/// a nested component such as `VALARM` belong to that component, not to
/// this one.
pub struct Component {
	/// The component name, uppercased.
	pub name: String,
	properties: Vec<Property>,
}

/// The most content lines (every property line, at any depth, that is not a
/// `BEGIN` or `END`) one object may hold. A stored object is at most 4 MiB,
/// which may hold twenty thousand series of three lines each: those have to
/// stay searchable. The rest, up to about 800,000 short lines, is not held in
/// memory; an object past this bound is refused, not searched.
pub const MAX_OBJECT_PROPERTIES: usize = 100_000;

/// Every top-level component of the iCalendar object `ics`, after unfolding
/// continuation lines, and whether the object holds more than
/// [`MAX_OBJECT_PROPERTIES`] property lines. When it does, the parse stops
/// there and the components are incomplete: the caller must refuse the object.
pub fn top_level(ics: &str) -> (Vec<Component>, bool) {
	let mut out = Vec::new();
	let mut stack: Vec<Component> = Vec::new();
	let mut properties = 0usize;
	for line in super::caldav::unfold(ics).lines() {
		let line = line.trim_end_matches('\r');
		let Some(property) = parse_line(line) else {
			continue;
		};
		match property.name.as_str() {
			"BEGIN" => stack.push(Component {
				name: property.value.trim().to_ascii_uppercase(),
				properties: Vec::new(),
			}),
			"END" => {
				let Some(component) = stack.pop() else {
					continue;
				};
				if stack
					.last()
					.is_some_and(|parent| parent.name == "VCALENDAR")
				{
					out.push(component);
				}
			}
			_ => {
				if properties == MAX_OBJECT_PROPERTIES {
					return (out, true);
				}
				properties += 1;
				if let Some(top) = stack.last_mut() {
					top.properties.push(property);
				}
			}
		}
	}
	(out, false)
}

/// Split a content line at the first `:` outside a quoted parameter value.
pub(super) fn parse_line(line: &str) -> Option<Property> {
	let mut quoted = false;
	let colon = line.char_indices().find_map(|(i, c)| {
		if c == '"' {
			quoted = !quoted;
		}
		(c == ':' && !quoted).then_some(i)
	})?;
	let (head, value) = (&line[..colon], &line[colon + 1..]);
	let (name, params) = head.split_once(';').unwrap_or((head, ""));
	Some(Property {
		name: name.trim().to_ascii_uppercase(),
		params: params.to_string(),
		value: value.to_string(),
	})
}

impl Component {
	/// How many property lines the component holds, whatever their names.
	pub fn property_count(&self) -> usize {
		self.properties.len()
	}

	/// Every value of the property `name`, one per occurrence.
	pub fn values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
		self.properties
			.iter()
			.filter(move |p| p.name == name)
			.map(|p| p.value.as_str())
	}

	/// When the component happens. A `VTODO` ends at its `DUE`.
	pub(super) fn timing(&self) -> Timing {
		let todo = self.name == "VTODO";
		let mut timing = Timing::default();
		for property in &self.properties {
			let name = match property.name.as_str() {
				"DUE" if todo => "DTEND",
				"DTEND" if todo => continue,
				name => name,
			};
			timing.apply(name, &property.params, &property.value);
		}
		timing
	}
}

/// Parse an RFC 5545 §3.3.6 duration (`P1D`, `PT1H30M`, `P2W`, `-PT15M`)
/// into seconds.
pub(super) fn duration(value: &str) -> Option<i64> {
	let value = value.trim();
	let (sign, rest) = match value.as_bytes().first()? {
		b'-' => (-1, &value[1..]),
		b'+' => (1, &value[1..]),
		_ => (1, value),
	};
	let rest = rest.strip_prefix('P')?;
	let mut total = 0i64;
	let mut number = String::new();
	let mut in_time = false;
	for c in rest.chars() {
		match c {
			'0'..='9' => number.push(c),
			'T' if number.is_empty() => in_time = true,
			_ => {
				let n: i64 = number.parse().ok()?;
				number.clear();
				let unit = match (c, in_time) {
					('W', false) => 7 * DAY,
					('D', false) => DAY,
					('H', true) => 3600,
					('M', true) => 60,
					('S', true) => 1,
					_ => return None,
				};
				total = total.checked_add(n.checked_mul(unit)?)?;
			}
		}
	}
	number.is_empty().then_some(sign * total)
}
