//! The zones the screens leave out, shared between the probe task and every
//! checker that was built for it.

use std::collections::HashSet;
use std::sync::{Arc, RwLock};

use super::Test;

/// A handle to the set of paused zones. Clones share the set; the default one
/// is empty and nothing fills it.
#[derive(Debug, Clone, Default)]
pub(crate) struct Paused(Arc<RwLock<HashSet<(Test, String)>>>);

impl Paused {
	/// Whether `zone` is paused for the lookups of kind `test`.
	pub(crate) fn contains(&self, test: Test, zone: &str) -> bool {
		let zones = self
			.0
			.read()
			.unwrap_or_else(|poisoned| poisoned.into_inner());
		!zones.is_empty() && zones.contains(&(test, super::normalize(zone)))
	}

	/// Make `paused` the whole set.
	pub(crate) fn replace(&self, paused: HashSet<(Test, String)>) {
		*self
			.0
			.write()
			.unwrap_or_else(|poisoned| poisoned.into_inner()) = paused;
	}
}
