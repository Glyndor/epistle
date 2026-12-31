//! The `[search]` section: whether the full-text index is kept at all.

use serde::Deserialize;

/// The `[search]` section.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Search {
	/// Whether the full-text index is kept (default: off). While it is off,
	/// nothing is created, read or queued for it.
	pub index: bool,
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn the_index_is_off_by_default_and_unknown_keys_are_refused() {
		assert!(!Search::default().index);
		assert!(toml::from_str::<Search>("index = true\nbogus = 1\n").is_err());
		assert!(
			toml::from_str::<Search>("index = true\n")
				.map(|s| s.index)
				.unwrap_or(false)
		);
	}
}
