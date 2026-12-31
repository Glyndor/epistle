//! What the worker tells the metrics about an entry.

use uuid::Uuid;

use super::Worker;
use super::conversation::Conversation;
use crate::metrics::Counted;
use crate::storage::Envelope;

impl Worker {
	/// Time each recipient `conversation` delivered, from when message `id` was
	/// queued.
	pub(super) fn observe_delivery(&self, id: Uuid, conversation: &Conversation, now: u64) {
		let age = std::time::Duration::from_secs(self.message_age(id, now));
		for (recipient, result) in &conversation.results {
			if result.is_ok() && conversation.capped_for(recipient).is_none() {
				self.metric(|metrics| metrics.delivered_after(age));
			}
		}
	}

	/// Count the outcome of `envelope` under the hosted domain that sends it.
	pub(super) fn count_outcome(&self, envelope: &Envelope, counted: Counted) {
		self.metric(|metrics| {
			let sender = envelope
				.reverse_path
				.rsplit_once('@')
				.map(|(_, domain)| domain);
			let owner = envelope.owner.as_deref();
			metrics.count_under(counted, owner.into_iter().chain(sender));
		});
	}
}
