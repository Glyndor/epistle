//! The `[calendar]` section: how calendar times that name no zone are read.

use serde::Deserialize;

use super::ConfigError;

/// The `[calendar]` section.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Calendar {
	/// The zone of floating times and all-day events in a calendar that
	/// names none of its own (default: `UTC`).
	pub default_timezone: String,
}

impl Default for Calendar {
	fn default() -> Self {
		Self {
			default_timezone: "UTC".to_string(),
		}
	}
}

impl Calendar {
	/// The zone is one the zone database of the host has.
	pub(super) fn validate(&self) -> Result<(), ConfigError> {
		if crate::webdav::tz::is_known(&self.default_timezone) {
			return Ok(());
		}
		Err(ConfigError::Invalid(format!(
			"[calendar] default_timezone {:?} is not a time zone this host knows: write an IANA name such as Europe/Madrid",
			self.default_timezone
		)))
	}
}

#[cfg(test)]
mod tests;
