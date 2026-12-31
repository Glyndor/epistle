//! A list of MIME types, looked up once per declared type however long the
//! list is.

use std::collections::BTreeSet;

/// Entries of `type/subtype` or `type/*`.
#[derive(Clone, Debug, Default)]
pub(super) struct TypeList {
	exact: BTreeSet<String>,
	families: BTreeSet<String>,
}

impl TypeList {
	pub(super) fn new(patterns: &[String]) -> Self {
		let mut list = Self::default();
		for pattern in patterns {
			let pattern = pattern.trim().to_ascii_lowercase();
			match pattern.strip_suffix("/*") {
				Some(family) => list.families.insert(family.to_string()),
				None => list.exact.insert(pattern),
			};
		}
		list
	}

	pub(super) fn is_empty(&self) -> bool {
		self.exact.is_empty() && self.families.is_empty()
	}

	/// Whether the declared `kind` (`type/subtype`) is named by an entry.
	pub(super) fn matches(&self, kind: &str) -> bool {
		let kind = kind.trim().to_ascii_lowercase();
		self.exact.contains(&kind)
			|| kind
				.split_once('/')
				.is_some_and(|(family, _)| self.families.contains(family))
	}
}
