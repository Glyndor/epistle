//! Handing held submissions on once their time has come.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use super::frame::Held;
use super::{Pending, UndoStore};
use crate::smtp::sink::{MessageSink, SinkError, Submission, SubmitterId};
use crate::util::blocking::may_block;

/// How often the releaser looks for submissions that are due.
const TICK: Duration = Duration::from_secs(1);

/// A submission the sink kept failing to take is given up on after this
/// long, and its sender told, rather than retried for ever.
const GIVE_UP_SECS: u64 = 86_400;

/// The wait before the first retry of a submission the sink could not take
/// yet. Each further failure doubles it, up to [`RETRY_MAX_SECS`].
const RETRY_FIRST_SECS: u64 = 2;

/// The longest wait between two attempts to hand a submission on.
const RETRY_MAX_SECS: u64 = 3_600;

/// How long a submission waits before its next attempt, given the `earlier`
/// failures that came before the one just seen: none for the first wait.
pub(super) fn retry_delay(earlier: u32) -> u64 {
	RETRY_FIRST_SECS
		.saturating_mul(1u64 << earlier.min(32))
		.min(RETRY_MAX_SECS)
}

/// How the notice to a sender whose message could not be handed on is
/// written: the same hostname and headers as every other report.
#[derive(Debug, Clone)]
pub struct NoticeStyle {
	/// The host name the notice says it comes from.
	pub hostname: String,
	/// Write `Auto-Submitted: auto-generated`.
	pub auto_submitted: bool,
	/// Write `X-Auto-Response-Suppress`.
	pub auto_response_suppress: bool,
}

/// What one pass did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Pass {
	/// Submissions handed on.
	pub released: usize,
	/// Submissions given up on, whose sender was told.
	pub refused: usize,
	/// Submissions left for the next pass: the sink could not take them yet.
	pub waiting: usize,
}

/// Releases what is due from an [`UndoStore`] into the sink the submission
/// path ends in.
pub struct Releaser {
	store: Arc<UndoStore>,
	inner: Arc<dyn MessageSink>,
	style: NoticeStyle,
	/// What an earlier process had claimed and not handed on, until it is
	/// released again. `None` until the claims are back in `pending/`: the
	/// store lock was held by another process when they were due to move.
	recovered: Mutex<Option<Vec<Pending>>>,
}

/// Whether an error is the store lock being held elsewhere past its wait.
fn busy(error: &std::io::Error) -> bool {
	error.kind() == std::io::ErrorKind::TimedOut
}

/// Whether a refusal is the message's own and will come again.
fn permanent(error: &SinkError) -> bool {
	!matches!(
		error,
		SinkError::Unavailable(_) | SinkError::ScanUnavailable | SinkError::EvidenceUnavailable(_)
	)
}

impl Releaser {
	/// Release from `store` into `inner`. Nothing is handed on yet: see
	/// [`release_recovered`](Self::release_recovered). The store is read here
	/// on a runtime that may wait, so a lock held elsewhere does not stall the
	/// worker that runs it.
	pub fn new(store: Arc<UndoStore>, inner: Arc<dyn MessageSink>, style: NoticeStyle) -> Self {
		let releaser = Self {
			store,
			inner,
			style,
			recovered: Mutex::new(None),
		};
		let started = SystemTime::now();
		may_block(|| {
			// A staged entry whose submission is not claimed is one nothing will
			// publish. Looked at before the claims are moved.
			let swept = releaser.store.claimed_ids().and_then(|claimed| {
				releaser
					.inner
					.sweep_released(&claimed, started)
					.map_err(|error| std::io::Error::other(error.to_string()))
			});
			if let Err(error) = swept {
				tracing::warn!(%error, "staged queue entries could not be swept");
			}
			// A claim left by a process that died is retried by this one.
			releaser.recover_once();
		});
		releaser
	}

	/// Put back the claims an earlier process left, the first time the store
	/// can be locked for it. While another process holds the lock the claims
	/// stay where they are and `false` is answered, and the next call tries
	/// again.
	fn recover_once(&self) -> bool {
		let mut recovered = self
			.recovered
			.lock()
			.unwrap_or_else(PoisonError::into_inner);
		if recovered.is_some() {
			return true;
		}
		match self.store.recover() {
			Ok(moved) => *recovered = Some(moved),
			Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {
				tracing::warn!(
					file = %self.store.lock_path().display(),
					%error,
					"the store lock is held by another process of this data directory, such as a running server or an offline command like `epistle undo cancel`; the claimed submissions wait for the next release pass"
				);
				return false;
			}
			Err(error) => {
				tracing::warn!(%error, "claimed held submissions could not be put back");
				*recovered = Some(Vec::new());
			}
		}
		true
	}

	/// Finish what an earlier process left claimed, whether it is due or not:
	/// queue the entry of each submission in `handed/`, and release again
	/// what was in `inflight/`. The server calls it before it accepts
	/// connections and before the queue worker starts, so that no local copy
	/// stored before the process died has been moved since. A failure is
	/// logged and leaves the claim for its next attempt. While the claims
	/// cannot be put back, nothing is handed on.
	pub fn release_recovered(&self, now: u64) -> Pass {
		let mut pass = Pass::default();
		if !self.recover_once() {
			return pass;
		}
		match self.store.handed() {
			Ok(handed) => {
				for held in handed {
					match self.complete(&held, now) {
						Ok(()) => pass.released += 1,
						Err(error) => {
							tracing::warn!(id = %held.id, %error, "a handed-on submission is not queued yet");
							pass.waiting += 1;
						}
					}
				}
			}
			Err(error) => tracing::warn!(%error, "handed-on submissions cannot be listed"),
		}
		let recovered = self
			.recovered
			.lock()
			.unwrap_or_else(PoisonError::into_inner)
			.as_mut()
			.map(std::mem::take)
			.unwrap_or_default();
		for pending in recovered {
			if let Err(error) = self.release_pending(&pending, now, &mut pass) {
				tracing::warn!(id = %pending.id, %error, "a recovered submission is not released");
			}
		}
		pass
	}

	/// Hand on every submission whose due time is `now` or before, after
	/// whatever [`release_recovered`](Self::release_recovered) finds.
	///
	/// Each message is claimed (moved to `inflight/` under the store's lock)
	/// before the sink sees it, so a cancel and a release cannot both win and
	/// two releasers cannot both send it. The sink stages the entry for the
	/// remote recipients and stores the local copies; the claim is moved to
	/// `handed/`; the staged entry is queued; the release is recorded. A
	/// process that dies on the way is taken up at the next start where it
	/// stopped, and each recipient gets the message once: before `handed/`
	/// nothing was queued and a local copy already stored is found by its
	/// name, and after it only the queueing and the record are left.
	///
	/// A hand-on that fails part way keeps the recipients it already served,
	/// and the next attempt, due after a wait that doubles each time, hands on
	/// only the rest.
	pub fn release_due(&self, now: u64) -> std::io::Result<Pass> {
		// Nothing is released while the claims of an earlier process are not
		// back in `pending/`.
		if !self.recover_once() {
			return Ok(Pass::default());
		}
		let mut pass = self.release_recovered(now);
		for pending in self.store.due(now)? {
			match self.release_pending(&pending, now, &mut pass) {
				Ok(()) => {}
				// The store lock is held elsewhere: what is left waits for the next pass.
				Err(error) if busy(&error) => return Ok(pass),
				Err(error) => return Err(error),
			}
		}
		match self.store.prune(now) {
			Err(error) if busy(&error) => {}
			other => other?,
		}
		Ok(pass)
	}

	/// Claim `pending` and release it, counting what became of it in `pass`.
	fn release_pending(&self, pending: &Pending, now: u64, pass: &mut Pass) -> std::io::Result<()> {
		// Claimed under the store's lock before anything is handed on: a
		// cancel that comes later is refused, and one that came first has
		// already removed the file, so the claim finds nothing.
		let mut held = match self.store.claim(pending) {
			Ok(Some(held)) => held,
			Ok(None) => return Ok(()),
			Err(error) if busy(&error) => return Err(error),
			// One submission that cannot be claimed or read holds back no
			// other. What was claimed stays in `inflight/` until a start puts
			// it back.
			Err(error) => {
				tracing::warn!(id = %pending.id, %error, "a held submission cannot be read and is left where it is");
				return Ok(());
			}
		};
		match self.release_one(&mut held, now) {
			Ok(Outcome::Released) => pass.released += 1,
			Ok(Outcome::Refused) => pass.refused += 1,
			Ok(Outcome::Handed) => pass.waiting += 1,
			Ok(Outcome::Waiting) => {
				self.retry_later(&mut held, now)?;
				pass.waiting += 1;
			}
			Err(error) => {
				tracing::warn!(id = %pending.id, %error, "held submission cannot be released");
				match self.retry_later(&mut held, now) {
					Ok(()) => pass.waiting += 1,
					// The claim is no longer in `inflight/`: what failed came
					// after it was moved or forgotten, so there is nothing to
					// put back and the rest of the pass goes on.
					Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
					Err(error) => return Err(error),
				}
			}
		}
		Ok(())
	}

	/// Queue the staged entry of a submission in `handed/` and record its
	/// release.
	fn complete(&self, held: &Held, now: u64) -> std::io::Result<()> {
		self.inner
			.publish_released(held.id)
			.map_err(|error| std::io::Error::other(error.to_string()))?;
		self.store.finish(held, now)
	}

	/// Drop what the sink staged for a submission that is not handed on now.
	fn discard(&self, held: &Held) {
		if let Err(error) = self.inner.discard_released(held.id) {
			tracing::warn!(id = %held.id, %error, "a staged queue entry was not removed");
		}
	}

	/// Put `held` back for its next attempt, due once the wait its failures
	/// call for has passed, with what was served kept in the file.
	fn retry_later(&self, held: &mut Held, now: u64) -> std::io::Result<()> {
		held.attempts = held.attempts.saturating_add(1);
		self.store.requeue(
			held,
			now.saturating_add(retry_delay(held.attempts.saturating_sub(1))),
		)?;
		// Only once the claim is back in `pending/`: one that had reached
		// `handed/` still needs its staged entry.
		self.discard(held);
		Ok(())
	}

	fn release_one(&self, held: &mut Held, now: u64) -> std::io::Result<Outcome> {
		let mut copy = held.message.clone();
		copy.recipients
			.retain(|recipient| !held.served.contains(recipient));
		// Every recipient was handed on by an earlier attempt, and only the
		// record of it was left to write: the message is not handed on again.
		if copy.recipients.is_empty() {
			self.store.finish(held, now)?;
			return Ok(Outcome::Released);
		}
		// The queue entry is written under the identifier the account held
		// when it submitted, not the one whoever holds the name has now.
		let submission = Submission {
			account_id: SubmitterId::Captured(held.account_id),
			..held.submission.clone()
		};
		match self.inner.submit_released(
			copy,
			held.id,
			&held.account,
			&submission,
			&mut held.served,
		) {
			Ok(()) => {
				self.store.hand_over(held)?;
				match self.complete(held, now) {
					Ok(()) => Ok(Outcome::Released),
					Err(error) => {
						tracing::warn!(id = %held.id, %error, "a handed-on submission is not queued yet");
						Ok(Outcome::Handed)
					}
				}
			}
			Err(error)
				if permanent(&error) || now.saturating_sub(held.release_at) > GIVE_UP_SECS =>
			{
				tracing::warn!(id = %held.id, %error, "a held submission was refused when released");
				self.tell_sender(&held.message, &error);
				// The sender has been told: nothing of the submission is to be
				// handed on again, and a retry of the record would tell twice.
				held.served = held.message.recipients.clone();
				self.discard(held);
				self.store.finish(held, now)?;
				Ok(Outcome::Refused)
			}
			Err(error) => {
				tracing::warn!(id = %held.id, %error, "a held submission could not be handed on yet");
				Ok(Outcome::Waiting)
			}
		}
	}

	/// The message was accepted and the sender told so, so a refusal found
	/// at release is reported to the sender like any other failure.
	fn tell_sender(&self, message: &crate::smtp::session::AcceptedMessage, error: &SinkError) {
		let reason =
			format!("550 5.7.0 the message could not be delivered after the send delay: {error}");
		let notice = crate::queue::bounce::build(
			&self.style.hostname,
			&message.reverse_path,
			&message.recipients,
			&reason,
			&message.data,
			std::time::SystemTime::now(),
			self.style.auto_submitted,
			self.style.auto_response_suppress,
		);
		match notice {
			Some(notice) => {
				if let Err(error) = self.inner.deliver_report(notice) {
					tracing::error!(%error, "the notice of a refused held submission was not delivered");
				}
			}
			None => tracing::error!("a refused held submission has no sender to tell"),
		}
	}

	/// Run [`release_due`](Self::release_due) every second for as long as
	/// the process lives. The store is on disk, so a restart picks up what
	/// was waiting.
	pub fn spawn(self: Arc<Self>) {
		tokio::spawn(async move {
			let mut ticker = tokio::time::interval(TICK);
			ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
			loop {
				ticker.tick().await;
				let releaser = Arc::clone(&self);
				let now = crate::storage::delivery_log::now_epoch();
				let result = tokio::task::spawn_blocking(move || releaser.release_due(now)).await;
				match result {
					Ok(Ok(_)) => {}
					Ok(Err(error)) => tracing::warn!(%error, "held submissions cannot be listed"),
					Err(error) => tracing::error!(%error, "the release pass panicked"),
				}
			}
		});
	}
}

enum Outcome {
	Released,
	Refused,
	Waiting,
	/// In `handed/`: the next pass queues its entry.
	Handed,
}
