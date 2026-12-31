//! What a whole check says: everything verified, something wrong, or
//! something that could not be checked. One rule for every surface.

use super::{Check, Status};

/// The result of a set of checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
	/// Everything that was checked is as expected.
	Ok,
	/// Something is missing or wrong.
	Drift,
	/// Nothing wrong was seen, and something could not be checked.
	Unknown,
}

impl Outcome {
	/// The outcome of `checks`. A check left out on purpose changes nothing.
	pub fn of<'a>(checks: impl IntoIterator<Item = &'a Check>) -> Self {
		checks.into_iter().fold(Outcome::Ok, |seen, check| {
			seen.and(match check.status {
				Status::Ok | Status::Skipped => Outcome::Ok,
				Status::Missing => Outcome::Drift,
				Status::LookupError => Outcome::Unknown,
			})
		})
	}

	/// The outcome of two sets taken together: drift wins over unknown, and
	/// unknown over ok.
	pub fn and(self, other: Self) -> Self {
		match (self, other) {
			(Outcome::Drift, _) | (_, Outcome::Drift) => Outcome::Drift,
			(Outcome::Unknown, _) | (_, Outcome::Unknown) => Outcome::Unknown,
			(Outcome::Ok, Outcome::Ok) => Outcome::Ok,
		}
	}

	/// How the JSON spells the outcome.
	pub const fn name(self) -> &'static str {
		match self {
			Outcome::Ok => "ok",
			Outcome::Drift => "drift",
			Outcome::Unknown => "unknown",
		}
	}
}

/// Whether everything was verified: no record is missing and no lookup failed.
pub fn all_ok(checks: &[Check]) -> bool {
	Outcome::of(checks) == Outcome::Ok
}
