//! `[audit]`: whether the audit events of the management API are kept on disk
//! and for how long. Server scope only.

use serde::Deserialize;

use super::ConfigError;

/// The longest the audit log can be kept, in days.
pub const MAX_KEEP_DAYS: u32 = 3650;

/// The `[audit]` configuration section.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Audit {
	/// Days of audit events to keep under `<data_dir>/audit/`. `0`, the
	/// default, keeps nothing: the events are only log lines.
	#[serde(default)]
	pub keep_days: u32,
}

impl super::Config {
	/// `keep_days` is at most [`MAX_KEEP_DAYS`].
	pub(in crate::config) fn validate_audit(&self) -> Result<(), ConfigError> {
		if self.audit.keep_days > MAX_KEEP_DAYS {
			return Err(ConfigError::Invalid(format!(
				"[audit] keep_days must be at most {MAX_KEEP_DAYS}"
			)));
		}
		Ok(())
	}
}

#[cfg(test)]
mod tests;
