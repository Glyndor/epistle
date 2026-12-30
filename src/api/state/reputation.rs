//! The database the sender reputation routes read and reset.

use sqlx::PgPool;

use super::ApiState;

impl ApiState {
	/// Serve the sender reputation tallies from `pool`, faded by
	/// `half_life_days`. Must be set before the state is shared. Without it
	/// the reputation routes answer that the tallies are not manageable, as
	/// `epistle antispam reputation` does without a `[database]`.
	pub fn with_reputation(mut self, pool: PgPool, half_life_days: u32) -> Self {
		if let Some(inner) = std::sync::Arc::get_mut(&mut self.inner) {
			inner.reputation = Some((pool, half_life_days));
		}
		self
	}

	/// The database and half-life of the reputation tallies, when the server
	/// has a database.
	pub(crate) fn reputation(&self) -> Option<&(PgPool, u32)> {
		self.inner.reputation.as_ref()
	}
}
