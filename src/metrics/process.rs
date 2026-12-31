//! What the running process is: its version and when it started.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use super::render::{Family, Sample};

/// When the metrics of this process were made, in Unix seconds.
#[derive(Debug)]
pub(super) struct Started(u64);

impl Default for Started {
	fn default() -> Self {
		Started(
			SystemTime::now()
				.duration_since(UNIX_EPOCH)
				.map_or(0, |elapsed| elapsed.as_secs()),
		)
	}
}

impl Started {
	/// The build and the start time.
	pub(super) fn families(&self) -> [Family; 2] {
		let version = BTreeMap::from([("version", env!("CARGO_PKG_VERSION").to_string())]);
		[
			Family::gauge(
				"mail_build_info",
				"The version that runs; the value is always 1.",
				vec![Sample::new(version, 1u64)],
			),
			Family::gauge(
				"mail_start_time_seconds",
				"When the server started, in Unix seconds.",
				vec![Sample::plain(self.0)],
			),
		]
	}
}
