//! The failures an import or an export records: an entry it could not store or
//! read. The command finishes the rest, names the first [`NAMED`] of them,
//! counts the others and exits with a failure.

use std::io;

/// The most failures a command names one by one. The rest are only counted.
pub(super) const NAMED: usize = 20;

/// Something a command could not process, and why.
pub(super) struct Failure {
	/// How the thing is named: `entry 3`, the path of a file, or a message id
	/// within its mailbox.
	pub(super) name: String,
	/// Why it failed, as the error reports it.
	pub(super) reason: String,
}

impl Failure {
	/// A failure of the thing called `name`, with the error that stopped it.
	pub(super) fn new(name: String, error: &io::Error) -> Self {
		Self {
			name,
			reason: error.to_string(),
		}
	}
}

/// Name the first [`NAMED`] failures on stderr, one `could not {action} {name}:
/// {reason}` line each, then how many more there are.
pub(super) fn print(action: &str, failures: &[Failure]) {
	for failure in failures.iter().take(NAMED) {
		super::style::error(format_args!(
			"could not {action} {}: {}",
			failure.name, failure.reason
		));
	}
	let rest = failures.len().saturating_sub(NAMED);
	if rest > 0 {
		super::style::error(format_args!("and {rest} more"));
	}
}

/// The first [`NAMED`] failures as JSON objects with `name` and `reason`.
pub(super) fn json(failures: &[Failure]) -> Vec<serde_json::Value> {
	failures
		.iter()
		.take(NAMED)
		.map(|failure| serde_json::json!({ "name": failure.name, "reason": failure.reason }))
		.collect()
}
