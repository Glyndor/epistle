//! The retry plan a delay warning describes: when the next attempt is due and
//! when this server gives up on a message still waiting for delivery.

use std::time::{Duration, UNIX_EPOCH};

use crate::queue::bounce::RetryPlan;
use crate::storage::Envelope;

impl super::Worker {
	/// The plan for the recipients of `envelope` that are still pending and
	/// want a DSN: the earliest attempt still ahead, and the earliest time a
	/// recipient runs out of its maximum age.
	pub(super) fn delay_plan(&self, id: uuid::Uuid, envelope: &Envelope) -> RetryPlan {
		let now = self.now_epoch();
		let recipients: Vec<String> = envelope
			.pending()
			.into_iter()
			.filter(|recipient| !envelope.no_dsn.contains(recipient))
			.collect();
		let next_attempt = recipients
			.iter()
			.map(|recipient| envelope.recipient_state(recipient).next_attempt)
			.filter(|at| *at > now)
			.min()
			.map(|at| UNIX_EPOCH + Duration::from_secs(at));
		let left_secs = recipients
			.iter()
			.map(|recipient| {
				self.max_age_secs
					.saturating_sub(self.window_used(id, envelope, recipient, now))
			})
			.min()
			.unwrap_or(0);
		RetryPlan {
			next_attempt,
			give_up: UNIX_EPOCH + Duration::from_secs(now.saturating_add(left_secs)),
		}
	}
}
