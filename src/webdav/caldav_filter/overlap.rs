//! The RFC 4791 §9.9 overlap test a `time-range` applies to one component.

use std::collections::{HashMap, HashSet};

use crate::webdav::series::{self, Context, Instance, Object};

use super::{TimeRange, Verdict};

/// What the series of one `UID` gave over one range.
#[derive(Default)]
struct Followed {
	/// The components with an instance inside the range.
	hits: HashSet<usize>,
	/// A series was not expanded, or only in part.
	short: bool,
}

/// The series already expanded for the overrides that follow them: each is
/// expanded once per range, however many overrides of an object ask.
#[derive(Default)]
pub(super) struct Seen(HashMap<(usize, i64, i64), Followed>);

impl Seen {
	/// What the components at `series` give over `range`.
	fn of(
		&mut self,
		object: &Object,
		series: &[usize],
		range: TimeRange,
		context: &mut Context<'_>,
		left: &mut usize,
	) -> Option<&Followed> {
		let key = (*series.first()?, range.start, range.end);
		Some(self.0.entry(key).or_insert_with(|| {
			let mut followed = Followed::default();
			for &source in series {
				let window = (range.start, range.end);
				let Ok(found) = series::instances(object, source, window, false, context, left)
				else {
					followed.short = true;
					continue;
				};
				followed.short |= found.exceeded || found.partial;
				followed.hits.extend(
					found
						.instances
						.iter()
						.filter(|instance| within(instance, range))
						.map(|instance| instance.member),
				);
				if found.exceeded {
					break;
				}
			}
			followed
		}))
	}
}

fn within(instance: &Instance, range: TimeRange) -> bool {
	instance.start < range.end
		&& if instance.end > instance.start {
			instance.end > range.start
		} else {
			instance.start >= range.start
		}
}

/// Whether any instance of the component at `index` overlaps `range`,
/// following the table in RFC 4791 §9.9. The length of an instance comes from
/// `DTEND` (`DUE` for a `VTODO`), else `DURATION`, else one day for an all-day
/// start and zero otherwise. A `VTODO` without `DTSTART` is placed at its
/// `DUE`, and one with neither matches every range.
///
/// The expansion charges the caller's remaining work and answers
/// [`Verdict::Unknown`] when it could not tell: a series that was not expanded
/// may still hold an occurrence inside the range.
pub(super) fn overlaps(
	object: &Object,
	index: usize,
	todo: bool,
	range: TimeRange,
	context: &mut Context<'_>,
	seen: &mut Seen,
	left: &mut usize,
) -> Verdict {
	let member = object.member(index);
	if member.unreadable {
		return Verdict::Unknown;
	}
	if member.start.is_none() {
		if !todo {
			return Verdict::No;
		}
		let Some(due) = &member.end else {
			return Verdict::Matched;
		};
		return match series::instant(due, context, left, &mut 0) {
			Ok((first, last)) if range.start < last && range.end >= first => Verdict::Matched,
			Ok(_) => Verdict::No,
			Err(_) => Verdict::Unknown,
		};
	}
	let window = (range.start, range.end);
	let Ok(found) = series::instances(object, index, window, false, context, left) else {
		return Verdict::Unknown;
	};
	// One instance inside the range is enough.
	let own = |instance: &Instance| instance.member == index && within(instance, range);
	if found.instances.iter().any(own) {
		return Verdict::Matched;
	}
	if found.exceeded {
		return Verdict::Unknown;
	}
	let mut short = found.partial;
	// The occurrences an override changes from its own on are found by
	// expanding the series it belongs to.
	if member.is_override() && member.this_and_future {
		let series = object.series_of(&member.uid);
		if let Some(followed) = seen.of(object, series, range, context, left) {
			if followed.hits.contains(&index) {
				return Verdict::Matched;
			}
			short |= followed.short;
		}
	}
	if short { Verdict::Unknown } else { Verdict::No }
}
