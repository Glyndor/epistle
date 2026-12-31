//! What a post must be admitted to before it runs: a first attempt, within
//! the process and within its endpoint, and a retry, within its endpoint.
//! An event that finds none is dropped and counted, so that neither mail nor
//! another endpoint is ever held back. Only a task of its own, such as the
//! one of a removal, waits for the place of a first attempt.

use std::sync::{Arc, LazyLock};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::endpoint::{Attempt, Endpoint};
use super::waiting::Waiting;

/// The most first attempts in flight in the whole process.
pub(super) const MAX_FIRST_ATTEMPTS: usize = 512;

/// The most first attempts in flight to one endpoint, well under the bound of
/// the process, so a slow endpoint leaves places for the others. The server-wide
/// webhook has all of them, and the webhooks of one tenant share them, each with
/// an equal part of at least one: a tenant that declares more webhooks takes no
/// more of the process. Above 128 webhooks the parts add up to more than this;
/// only `max_webhooks` caps their number, 5 unless the operator raises it.
pub(super) const MAX_FIRST_ATTEMPTS_PER_ENDPOINT: usize = 128;

static PROCESS: LazyLock<Arc<Semaphore>> =
	LazyLock::new(|| Arc::new(Semaphore::new(MAX_FIRST_ATTEMPTS)));

/// The admission of the first attempts to one endpoint.
#[derive(Clone)]
pub(super) struct FirstAttempts {
	pub(super) process: Arc<Semaphore>,
	pub(super) endpoint: Arc<Semaphore>,
}

/// The place of one first attempt, free again when it is dropped.
pub(super) struct Slot {
	_endpoint: OwnedSemaphorePermit,
	_process: OwnedSemaphorePermit,
}

impl FirstAttempts {
	/// The admission of an endpoint that may have `places` first attempts.
	pub(super) fn new(places: usize) -> Self {
		FirstAttempts {
			process: Arc::clone(&PROCESS),
			endpoint: Arc::new(Semaphore::new(places)),
		}
	}

	/// A place for one attempt, or `None` when either bound is full.
	pub(super) fn take(&self) -> Option<Slot> {
		let endpoint = Arc::clone(&self.endpoint).try_acquire_owned().ok()?;
		let process = Arc::clone(&self.process).try_acquire_owned().ok()?;
		Some(Slot {
			_endpoint: endpoint,
			_process: process,
		})
	}

	/// A place for one attempt, waited for while either bound is full.
	pub(super) async fn wait(&self) -> Option<Slot> {
		let endpoint = Arc::clone(&self.endpoint).acquire_owned().await.ok()?;
		let process = Arc::clone(&self.process).acquire_owned().await.ok()?;
		Some(Slot {
			_endpoint: endpoint,
			_process: process,
		})
	}
}

/// Retry `body` against `endpoint` in a task of its own, if the endpoint
/// has a free slot. The slot is taken here, before the task exists, and
/// held by the task until it ends. A full bound drops the event: one
/// warning and one failure, and the other endpoints are not touched.
pub(super) fn retry_later_on(
	endpoint: Arc<Endpoint>,
	body: Vec<u8>,
	reason: String,
	waiting: Waiting,
) {
	let Ok(permit) = Arc::clone(&endpoint.permits).try_acquire_owned() else {
		tracing::warn!(attempts = 1, %reason, "webhook event dropped: this endpoint has too many retries pending");
		waiting.settle(false);
		return;
	};
	tokio::spawn(async move {
		// The permit belongs to this task: a panic unwinds the task and
		// releases it like a normal end, and a runtime that shuts down
		// drops the task with the waits it holds, and `waiting` with it.
		let _permit = permit;
		let mut attempts = 1u32;
		let mut reason = reason;
		for delay in endpoint.delays {
			tokio::time::sleep(delay).await;
			attempts += 1;
			match endpoint.post_once(body.clone()).await {
				Attempt::Sent => {
					tracing::debug!(attempts, "webhook delivered on a retry");
					waiting.settle(true);
					return;
				}
				Attempt::Final(reason) => {
					tracing::warn!(%reason, attempts, "webhook delivery given up");
					waiting.settle(false);
					return;
				}
				Attempt::Transient(next) => {
					tracing::debug!(reason = %next, attempts, "webhook attempt failed, retrying");
					reason = next;
				}
			}
		}
		tracing::warn!(%reason, attempts, "webhook delivery given up");
		waiting.settle(false);
	});
}
