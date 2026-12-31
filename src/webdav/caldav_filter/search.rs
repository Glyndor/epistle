//! One `calendar-query` request: its filter and how its times are read.

use std::sync::Arc;

use crate::webdav::tz::{Resolver, Zone};

use super::{CalendarQueryFilter, TooMuchWork, matches_in};

/// How the times of the objects searched are read.
#[derive(Debug, Default)]
pub(crate) struct Times {
	pub(crate) resolver: Resolver,
	/// The zone of floating times and dates.
	pub(crate) floating: Arc<Zone>,
}

/// A filter and the zone it reads floating times in, shared by every object of
/// a request.
pub(crate) struct Search {
	filter: CalendarQueryFilter,
	floating: Arc<Zone>,
}

impl Search {
	pub(crate) fn new(filter: CalendarQueryFilter, floating: Arc<Zone>) -> Self {
		Self { filter, floating }
	}
}

/// [`super::matches_within`] for one object of a request.
pub(crate) fn search(request: &Search, ics: &str, left: &mut usize) -> Result<bool, TooMuchWork> {
	// Zones are resolved afresh for each object: a resolver keeps the text of
	// every definition it built, which over a whole calendar has no bound.
	let mut times = Times {
		resolver: Resolver::default(),
		floating: Arc::clone(&request.floating),
	};
	matches_in(&request.filter, ics, left, &mut times)
}
