//! The addresses one conversation tried, for the delivery log and the debug
//! log. They are kept for the task that runs the conversation, so what opens
//! a connection does not have to hand them back through every caller.

use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use crate::storage::delivery_log::AddressAttempt;

/// The addresses tried so far, in order.
pub(crate) type Trail = Arc<Mutex<Vec<AddressAttempt>>>;

tokio::task_local! {
	static TRAIL: Trail;
}

/// Longest error kept for one address, in characters.
const ERROR_MAX: usize = 200;

/// Most addresses kept for one conversation, which is written on the log line
/// of each of its recipients: the first ones, and always the last.
const KEPT: usize = 8;

/// Run `conversation`, keeping in `trail` the addresses it tries.
pub(crate) fn keeping<F: Future>(trail: Trail, conversation: F) -> impl Future<Output = F::Output> {
	TRAIL.scope(trail, conversation)
}

/// Record an attempt on `address`: connected, or failed with `error`.
fn note(address: IpAddr, error: Option<String>) {
	match &error {
		None => tracing::debug!(%address, "connected"),
		Some(error) => tracing::debug!(%address, %error, "address failed"),
	}
	let error = error.map(|error| error.chars().take(ERROR_MAX).collect());
	// Outside a conversation (a probe) there is nothing to keep it for.
	let _ = TRAIL.try_with(|trail| {
		let mut tried = trail
			.lock()
			.unwrap_or_else(|poisoned| poisoned.into_inner());
		// The last one is the one that answered, or the last failure.
		if tried.len() >= KEPT {
			tried.pop();
		}
		tried.push(AddressAttempt { address, error });
	});
}

/// An attempt under way. One dropped before it ended, because the time of
/// the step around it ran out, is recorded as not answered.
pub(super) struct Attempt(Option<IpAddr>);

impl Attempt {
	/// The attempt on `address` that is about to start.
	pub(super) fn on(address: IpAddr) -> Self {
		Attempt(Some(address))
	}

	/// Record how it ended: connected, or failed with `error`.
	pub(super) fn ended(mut self, error: Option<String>) {
		if let Some(address) = self.0.take() {
			note(address, error);
		}
	}
}

impl Drop for Attempt {
	fn drop(&mut self) {
		if let Some(address) = self.0.take() {
			note(
				address,
				Some("no answer before the connect ended".to_string()),
			);
		}
	}
}
