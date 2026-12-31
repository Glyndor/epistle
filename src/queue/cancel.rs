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
use crate::webhook::{GivenUp, Webhook, WebhookEvent};

/// How [`remove_bounded`] posts the events of a removal: at most `in_flight`
/// at a time, and it waits for all of them for at most `deadline`. A server
/// that does not wait gives the events `deadline`, in all, to find a place.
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

/// The longest a removal waits for the place of one endpoint, well under the
/// total: an endpoint that runs out of it is not waited for again.
pub(crate) const FIRST_PLACE_WAIT: Duration = Duration::from_secs(5);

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
/// current runtime; without one, as in a command, they are posted before
/// this returns, within the bounds of [`remove`].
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

/// Post the events from one task on the current runtime, with the retries of
/// the server's webhook. The caller does not wait. Without a runtime each is
/// posted once, and waited for.
fn spawn_postings(webhook: &Arc<Webhook>, postings: Vec<Posting>) {
	let Ok(handle) = tokio::runtime::Handle::try_current() else {
		post_and_wait(webhook, postings, COMMAND);
		return;
	};
	let webhook = Arc::clone(webhook);
	handle.spawn(post_in_turns(webhook, postings, COMMAND));
}

/// Post the events at most `bounds.in_flight` at a time, each taking its place
/// when its turn comes, so the events of a large removal leave places for the
/// others. An endpoint with no place loses its own copy of the event, and
/// after [`FIRST_PLACE_WAIT`] without one it is not waited for again. The
/// posting ends `bounds.deadline` after it began; the events left then, or as
/// the server stops, are counted as failed.
pub(crate) fn post_in_turns(
	webhook: Arc<Webhook>,
	postings: Vec<Posting>,
	bounds: Bounds,
) -> impl Future<Output = ()> + Send {
	// Made before the future: a task dropped before its first poll counts too.
	let mut unposted = Unposted {
		webhook: Arc::clone(&webhook),
		left: postings.len(),
	};
	async move {
		let mut posts = JoinSet::new();
		let until = tokio::time::Instant::now() + bounds.deadline;
		let mut given_up = GivenUp::default();
		for (domain, event) in postings {
			if posts.len() >= bounds.in_flight {
				posts.join_next().await;
			}
			let left = until.saturating_duration_since(tokio::time::Instant::now());
			if left.is_zero() {
				break;
			}
			let wait = left.min(FIRST_PLACE_WAIT);
			let admitted = webhook
				.admit_in_turn(domain.as_deref(), &event, wait, &mut given_up)
				.await;
			unposted.left -= 1;
			posts.spawn(admitted.send(true));
		}
		drop(unposted);
		while posts.join_next().await.is_some() {}
	}
}

/// The events of a removal that have not had their turn. Dropped with any
/// left, they are logged once and counted as failed.
struct Unposted {
	webhook: Arc<Webhook>,
	left: usize,
}

impl Drop for Unposted {
	fn drop(&mut self) {
		if self.left > 0 {
			tracing::warn!(
				left = self.left,
				"webhook events not posted before the deadline or the stop, counted as failed"
			);
			self.webhook.count_failed(self.left);
		}
	}
}

/// Post the events, each with a single attempt, at most `bounds.in_flight` at
/// a time, and wait for them for at most `bounds.deadline`. The wait runs on a
/// runtime of its own in a thread of its own, so it does not depend on the
/// runtime of the caller, which may end when this returns. Events not
/// finished by then are logged at warn; those that never started are counted
/// as failed here, and those that started are counted by their hold when the
/// runtime drops it.
fn post_and_wait(webhook: &Arc<Webhook>, postings: Vec<Posting>, bounds: Bounds) {
	if postings.is_empty() {
		return;
	}
	let total = postings.len();
	let started = Arc::new(AtomicUsize::new(0));
	let unstarted = std::thread::scope(|scope| {
		let webhook = Arc::clone(webhook);
		let counter = Arc::clone(&started);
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
				let posting =
					post_bounded(webhook, postings, Arc::clone(&counter), bounds.in_flight);
				let _ = runtime
					.block_on(async { tokio::time::timeout(bounds.deadline, posting).await });
				total - counter.load(Ordering::SeqCst)
			})
			.join()
			.unwrap_or_else(|_| total - started.load(Ordering::SeqCst))
	});
	if unstarted > 0 {
		tracing::warn!(
			unstarted,
			total,
			"webhook events not started within the deadline, counted as failed"
		);
		webhook.count_failed(unstarted);
	}
}

/// The bounded posting of [`post_and_wait`]: a set of at most `in_flight`
/// tasks, each one attempt. `started` counts the events whose attempt began,
/// and it is raised by the first poll of the event, so an event is counted by
/// its hold or by the caller, never by both.
async fn post_bounded(
	webhook: Arc<Webhook>,
	postings: Vec<Posting>,
	started: Arc<AtomicUsize>,
	in_flight: usize,
) {
	let mut queue = postings.into_iter();
	let mut set = JoinSet::new();
	loop {
		while set.len() < in_flight {
			let Some((domain, event)) = queue.next() else {
				break;
			};
			let webhook = Arc::clone(&webhook);
			let started = Arc::clone(&started);
			set.spawn(async move {
				// Raised by the first poll: from here the event has its hold, which
				// counts it when dropped, so the caller must not count it again.
				started.fetch_add(1, Ordering::SeqCst);
				webhook.notify_once_for(domain.as_deref(), &event).await;
			});
		}
		if set.join_next().await.is_none() {
			break;
		}
	}
}
