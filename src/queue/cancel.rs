//! Shared side effects for removing a queued message.
//!
//! Each caller says how the `canceled` events of the removal are posted.
//! [`remove`] waits for them, for a command that exits when the removal
//! returns. [`remove_if`] spawns them on the runtime of the caller, the
//! server, which goes on after the call.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::task::JoinSet;

use crate::storage::{DeliveryLog, DeliveryOutcome, DeliveryRecord, Envelope, FsSpool};
use crate::webhook::{Webhook, WebhookEvent};

/// How [`remove_bounded`] posts the events of a removal: at most `in_flight`
/// at a time, and it waits for all of them for at most `deadline`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Bounds {
	/// The most events in flight at once.
	pub(crate) in_flight: usize,
	/// How long to wait for the events, in all.
	pub(crate) deadline: Duration,
}

/// The bounds of [`remove`], the command: eight at a time, a minute in all.
const COMMAND: Bounds = Bounds {
	in_flight: 8,
	deadline: Duration::from_secs(60),
};

/// An event with the hosted domain it belongs to.
type Posting = (Option<String>, WebhookEvent);

/// Remove one entry, then record its pending recipients and post their
/// `canceled` events, waiting for them: a command that exits when this
/// returns loses nothing it has not reported.
pub fn remove(
	spool: &FsSpool,
	evidence_root: &Path,
	data_dir: &Path,
	retention_days: u64,
	id: uuid::Uuid,
	now: u64,
	webhook: Option<&Arc<Webhook>>,
) -> std::io::Result<Envelope> {
	remove_bounded(
		spool,
		evidence_root,
		(data_dir, retention_days),
		id,
		now,
		webhook,
		COMMAND,
	)
}

/// [`remove`] with the bounds of its posting given: the command passes
/// [`COMMAND`], a test passes shorter ones.
pub(crate) fn remove_bounded(
	spool: &FsSpool,
	evidence_root: &Path,
	(data_dir, retention_days): (&Path, u64),
	id: uuid::Uuid,
	now: u64,
	webhook: Option<&Arc<Webhook>>,
	bounds: Bounds,
) -> std::io::Result<Envelope> {
	let (envelope, postings) = remove_collected(
		spool,
		evidence_root,
		(data_dir, retention_days),
		id,
		now,
		webhook.is_some(),
		|_| Ok(()),
	)?;
	if let Some(webhook) = webhook {
		post_and_wait(webhook, postings, bounds);
	}
	Ok(envelope)
}

/// [`remove`] for a caller that may be refused: `allowed` is asked about the
/// entry as it is under the spool's lock, and an error from it leaves the
/// entry as it was and records nothing. The events are spawned on the
/// current runtime, which must be running.
pub fn remove_if(
	spool: &FsSpool,
	evidence_root: &Path,
	(data_dir, retention_days): (&Path, u64),
	id: uuid::Uuid,
	now: u64,
	webhook: Option<&Arc<Webhook>>,
	allowed: impl FnOnce(&Envelope) -> std::io::Result<()>,
) -> std::io::Result<Envelope> {
	let (envelope, postings) = remove_collected(
		spool,
		evidence_root,
		(data_dir, retention_days),
		id,
		now,
		webhook.is_some(),
		allowed,
	)?;
	if let Some(webhook) = webhook {
		spawn_postings(webhook, postings);
	}
	Ok(envelope)
}

/// Remove the entry and record its pending recipients. The `canceled` events
/// are returned for the caller to post, in the order of the recipients, when
/// `collect` is set.
fn remove_collected(
	spool: &FsSpool,
	evidence_root: &Path,
	(data_dir, retention_days): (&Path, u64),
	id: uuid::Uuid,
	now: u64,
	collect: bool,
	allowed: impl FnOnce(&Envelope) -> std::io::Result<()>,
) -> std::io::Result<(Envelope, Vec<Posting>)> {
	let envelope = crate::evidence::cancel::remove_if(spool, evidence_root, id, allowed)?;
	let log = DeliveryLog::open(data_dir, retention_days);
	let mut postings = Vec::new();
	if log.is_enabled() {
		for recipient in &envelope.recipients {
			let state = envelope.recipient_state(recipient);
			if state.status != crate::storage::RecipientStatus::Pending {
				continue;
			}
			let record = DeliveryRecord {
				time: now,
				spool_id: id,
				account: envelope.account.clone(),
				from: envelope.reverse_path.clone(),
				recipient: recipient.clone(),
				outcome: DeliveryOutcome::Canceled,
				remote: state.remote.clone(),
				reply: state.last_error.clone(),
				attempt: state.attempts,
				extra: envelope.extra.clone(),
				class: envelope.class,
			};
			if let Err(error) = log.append_stamped(&record, envelope.account_id) {
				tracing::warn!(%id, %error, "delivery log write failed");
			}
			if collect {
				postings.push((
					envelope.owner.clone(),
					WebhookEvent::Canceled {
						spool_id: id,
						recipient: recipient.clone(),
						extra: envelope.extra.clone(),
					},
				));
			}
		}
	}
	Ok((envelope, postings))
}

/// Post the events from one task on the current runtime, at most as many at a
/// time as the command does, with the retries of the server's webhook. The
/// caller does not wait. Without a runtime the events are counted as failed
/// and logged, and so are those a runtime that ends leaves unposted.
fn spawn_postings(webhook: &Arc<Webhook>, postings: Vec<Posting>) {
	let Ok(handle) = tokio::runtime::Handle::try_current() else {
		tracing::warn!(
			unsent = postings.len(),
			"no runtime to post the webhook events"
		);
		webhook.count_failed(postings.len());
		return;
	};
	if postings.is_empty() {
		return;
	}
	let finished = Arc::new(AtomicUsize::new(0));
	// Made before the task: one dropped before it ever ran counts them too.
	let unsent = Unsent {
		webhook: Arc::clone(webhook),
		total: postings.len(),
		finished: Arc::clone(&finished),
	};
	let webhook = Arc::clone(webhook);
	handle.spawn(async move {
		let _unsent = unsent;
		post_bounded(webhook, postings, finished, COMMAND.in_flight, true).await;
	});
}

/// Counts as failed, when dropped, the events no attempt ended for.
struct Unsent {
	webhook: Arc<Webhook>,
	total: usize,
	finished: Arc<AtomicUsize>,
}

impl Drop for Unsent {
	fn drop(&mut self) {
		let unsent = self.total - self.finished.load(Ordering::SeqCst);
		if unsent > 0 {
			tracing::warn!(unsent, total = self.total, "webhook events not posted");
			self.webhook.count_failed(unsent);
		}
	}
}

/// Post the events, each with a single attempt, at most `bounds.in_flight` at
/// a time, and wait for them for at most `bounds.deadline`. The wait runs on a
/// runtime of its own in a thread of its own, so it does not depend on the
/// runtime of the caller, which may end when this returns. Events not
/// finished by then are logged at warn and counted as failed.
fn post_and_wait(webhook: &Arc<Webhook>, postings: Vec<Posting>, bounds: Bounds) {
	if postings.is_empty() {
		return;
	}
	let total = postings.len();
	let finished = Arc::new(AtomicUsize::new(0));
	let unfinished = std::thread::scope(|scope| {
		let webhook = Arc::clone(webhook);
		let finished = Arc::clone(&finished);
		scope
			.spawn(move || {
				let runtime = match tokio::runtime::Builder::new_current_thread()
					.enable_all()
					.build()
				{
					Ok(runtime) => runtime,
					Err(error) => {
						tracing::warn!(%error, "no runtime to post the webhook events");
						return total;
					}
				};
				let posting = post_bounded(
					webhook,
					postings,
					Arc::clone(&finished),
					bounds.in_flight,
					false,
				);
				let _ = runtime
					.block_on(async { tokio::time::timeout(bounds.deadline, posting).await });
				total - finished.load(Ordering::SeqCst)
			})
			.join()
			.unwrap_or(total)
	});
	if unfinished > 0 {
		tracing::warn!(
			unfinished,
			total,
			"webhook events not posted within the deadline, counted as failed"
		);
		webhook.count_failed(unfinished);
	}
}

/// The bounded posting of [`post_and_wait`] and [`spawn_postings`]: a set of
/// at most `in_flight` tasks, each one attempt, followed by the retries of the
/// webhook when `retry` is set. `finished` counts the events whose attempt
/// ended, and it is raised in the same step that counts the attempt, so an
/// event is never counted twice.
async fn post_bounded(
	webhook: Arc<Webhook>,
	postings: Vec<Posting>,
	finished: Arc<AtomicUsize>,
	in_flight: usize,
	retry: bool,
) {
	let mut queue = postings.into_iter();
	let mut set = JoinSet::new();
	loop {
		while set.len() < in_flight {
			let Some((domain, event)) = queue.next() else {
				break;
			};
			let webhook = Arc::clone(&webhook);
			let finished = Arc::clone(&finished);
			set.spawn(async move {
				if retry {
					webhook.notify_for(domain.as_deref(), &event).await;
				} else {
					webhook.notify_once_for(domain.as_deref(), &event).await;
				}
				finished.fetch_add(1, Ordering::SeqCst);
			});
		}
		if set.join_next().await.is_none() {
			break;
		}
	}
}
