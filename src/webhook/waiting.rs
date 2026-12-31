//! An event on its way to its endpoints, counted once for all of them, so
//! that an event still waiting when the server stops is counted.

use std::sync::{Arc, Mutex, PoisonError};

use uuid::Uuid;

use super::record;
use crate::metrics::Metrics;

/// One event on its way to its endpoints. It is counted once, when every
/// endpoint has its outcome: as sent when all of them took it, as failed
/// otherwise.
pub(super) struct Event {
	metrics: Option<Arc<Metrics>>,
	event_id: Uuid,
	tally: Mutex<Tally>,
}

struct Tally {
	waiting: usize,
	failed: bool,
}

impl Event {
	/// An event that waits for `endpoints` outcomes.
	pub(super) fn new(
		metrics: Option<Arc<Metrics>>,
		event_id: Uuid,
		endpoints: usize,
	) -> Arc<Self> {
		Arc::new(Event {
			metrics,
			event_id,
			tally: Mutex::new(Tally {
				waiting: endpoints,
				failed: false,
			}),
		})
	}

	/// One endpoint has its outcome. The last one counts the event.
	fn finish_one(&self, sent: bool) {
		let outcome = {
			let mut tally = self.tally.lock().unwrap_or_else(PoisonError::into_inner);
			tally.failed |= !sent;
			tally.waiting = tally.waiting.saturating_sub(1);
			(tally.waiting == 0).then_some(!tally.failed)
		};
		if let Some(sent) = outcome {
			record(self.metrics.as_deref(), sent);
		}
	}
}

/// The hold of one endpoint on its event. It ends with [`Waiting::settle`]
/// or, when it is dropped before that, as an outcome of failed: the tasks
/// of a runtime that stops drop what they hold.
pub(super) struct Waiting {
	event: Arc<Event>,
	settled: bool,
}

impl Waiting {
	pub(super) fn new(event: Arc<Event>) -> Self {
		Waiting {
			event,
			settled: false,
		}
	}

	/// Give the endpoint's outcome: sent or failed.
	pub(super) fn settle(mut self, sent: bool) {
		self.settled = true;
		self.event.finish_one(sent);
	}
}

impl Drop for Waiting {
	fn drop(&mut self) {
		if !self.settled {
			tracing::warn!(event_id = %self.event.event_id, "webhook event not delivered: it was still waiting when its task ended, as at a stop");
			self.event.finish_one(false);
		}
	}
}
