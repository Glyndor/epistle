//! The thread that runs submission scans. The routing sink is synchronous
//! and clamd's client is async, so one thread with one current-thread
//! runtime is started with the sink and takes every scan over a channel;
//! scans run on it concurrently, and a caller blocks only on its own answer.
//! It ends when the sink is dropped and the channel closes.
//!
//! Both the queue and the scans in flight are capped: each queued job
//! holds a whole message, so an unbounded queue let one sender pile up
//! memory and clamd connections. A full queue answers busy at once.
//!
//! An account may hold at most half of the places, queued or in flight, so
//! one sender cannot take every place. The places cap how many submissions
//! wait, not the order in which they are taken: a job waits behind the jobs
//! queued before it, so a sender with many queued jobs delays the turns of
//! the others. A job that the scanner does not take within the deadline is
//! answered busy as well: the deadline of a scan starts when the scanner
//! takes its job, so a job that waited past it was never scanned and is not
//! delivered unscanned. A job whose caller has stopped waiting is dropped
//! when the scanner takes it, without a scan.

use std::sync::Arc;
use std::sync::mpsc::{SyncSender, sync_channel};
use std::thread::ThreadId;
use std::time::Duration;

use tokio::sync::Semaphore;
use tokio::sync::mpsc::{Sender, channel};

use super::super::attachments::gate::Gate;
use super::super::clamd::{ClamdHook, Inspection};

/// Slack on top of the clamd deadline before a caller stops waiting. The
/// exchange itself is bounded by `clamd_timeout_secs`; this only covers
/// a scanner thread that is gone or starved.
const SLACK: Duration = Duration::from_secs(5);

/// Scans clamd works on at once.
pub(super) const MAX_IN_FLIGHT: usize = 16;

/// Scans waiting for a slot; past this a submission is told to retry.
pub(super) const MAX_QUEUED: usize = 64;

/// What the scanner tells the caller about its job, in this order: that it
/// took the job, which starts the clock of the scan, and then the answer.
enum Update {
	Taken,
	Answered(Inspection, ThreadId),
}

/// One scan: the message and where to send its updates.
struct Job {
	raw: Vec<u8>,
	answer: SyncSender<Update>,
}

/// The handle the sink keeps.
pub(super) struct Scanner {
	jobs: Sender<Job>,
	deadline: Duration,
	/// The clamd the scans run against, which counts a scan that got no turn.
	clamd: Arc<ClamdHook>,
	/// The places each account may hold, queued or in flight.
	shares: Arc<Gate>,
}

impl Scanner {
	/// Start the scanner thread for `clamd`.
	pub(super) fn start(clamd: Arc<ClamdHook>) -> std::io::Result<Self> {
		Self::start_with(clamd, MAX_IN_FLIGHT, MAX_QUEUED)
	}

	/// Start the scanner thread with these caps (each at least one).
	pub(super) fn start_with(
		clamd: Arc<ClamdHook>,
		in_flight: usize,
		queued: usize,
	) -> std::io::Result<Self> {
		let runtime = tokio::runtime::Builder::new_current_thread()
			.enable_all()
			.build()?;
		let deadline = clamd.timeout() + SLACK;
		let (jobs, mut queue) = channel::<Job>(queued.max(1));
		let slots = Arc::new(Semaphore::new(in_flight.max(1)));
		let places = in_flight.max(1) + queued.max(1);
		let scanner_clamd = Arc::clone(&clamd);
		std::thread::Builder::new()
			.name("submission-scan".into())
			.spawn(move || {
				runtime.block_on(async move {
					// Take a job only with a free slot, so jobs past the slots
					// stay in the bounded queue and a full queue is visible
					// to the sender.
					while let Ok(slot) = Arc::clone(&slots).acquire_owned().await {
						let Some(job) = queue.recv().await else {
							break;
						};
						// The caller's receiver is gone once it gave up: the job
						// is dropped unscanned and its slot returns at once.
						if job.answer.try_send(Update::Taken).is_err() {
							continue;
						}
						let clamd = Arc::clone(&clamd);
						tokio::spawn(async move {
							// clamd's own deadline bounds the exchange; this one
							// also bounds anything around it, so a slot always
							// comes back.
							let inspection =
								tokio::time::timeout(deadline, clamd.inspect(&job.raw))
									.await
									.unwrap_or(Inspection::Unscanned);
							let worker = std::thread::current().id();
							let _ = job.answer.try_send(Update::Answered(inspection, worker));
							drop(slot);
						});
					}
				});
			})?;
		Ok(Scanner {
			jobs,
			deadline,
			clamd: scanner_clamd,
			shares: Gate::new(places, places / 2),
		})
	}

	/// The deadline a job waits for a turn, and then for its answer, under
	/// test: a short one, so a test does not wait for the production one.
	#[cfg(test)]
	pub(super) fn with_turn_deadline(mut self, wait: Duration) -> Self {
		self.deadline = wait;
		self
	}

	/// Free places in the queue.
	#[cfg(test)]
	pub(super) fn queue_space(&self) -> usize {
		self.jobs.capacity()
	}

	/// Scan `raw` for `account` on the scanner thread and wait for the answer,
	/// with the id of the thread that scanned. `None` is a temporary failure:
	/// it is answered at once when the queue is full or the account holds its
	/// share of the places, and when the scanner does not take the job within
	/// the deadline. A scanner that is gone leaves the message unscanned, and
	/// so does one that does not answer within the deadline after it took the
	/// job, which the caller treats as `clamd_on_error` says.
	pub(super) fn scan(&self, raw: &[u8], account: &str) -> Option<(Inspection, Option<ThreadId>)> {
		let Some(_place) = self.shares.try_enter(account) else {
			tracing::warn!(
				"submission scanner gives this account no more turns; asking the client to retry"
			);
			self.clamd.record_no_turn();
			return None;
		};
		let (answer, answered) = sync_channel(2);
		let job = Job {
			raw: raw.to_vec(),
			answer,
		};
		match self.jobs.try_send(job) {
			Ok(()) => {}
			Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
				tracing::warn!("submission scanner queue is full; asking the client to retry");
				return None;
			}
			Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
				tracing::warn!("submission scanner is gone; the message is unscanned");
				return Some((Inspection::Unscanned, None));
			}
		}
		if !matches!(answered.recv_timeout(self.deadline), Ok(Update::Taken)) {
			tracing::warn!("submission scanner gave no turn in time; asking the client to retry");
			self.clamd.record_no_turn();
			return None;
		}
		Some(match answered.recv_timeout(self.deadline) {
			Ok(Update::Answered(inspection, worker)) => (inspection, Some(worker)),
			_ => {
				tracing::warn!("submission scanner did not answer; the message is unscanned");
				(Inspection::Unscanned, None)
			}
		})
	}
}
