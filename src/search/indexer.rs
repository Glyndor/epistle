//! The background indexer: drains each account's queues into its index, one
//! account at a time, at most 200 messages a second in the whole process.
//!
//! Removals are applied before pending messages. A message that cannot be read
//! any more (it was deleted after it was queued) is skipped.

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use uuid::Uuid;

use super::frame::Payload;
use super::payload::{Decoded, payload_for};
use super::queue::{self, Lane, Queued};
use super::{MessageKey, SearchError};
use crate::shutdown::Drain;
use crate::storage::MessageCrypto;
use crate::util::fs_walk::rooted;
use crate::util::path_component::AccountName;
use crate::util::path_component::AccountRoot;

/// How often the queues are looked at.
const TICK: Duration = Duration::from_secs(2);
/// Messages per index write, so one fsync covers a batch.
const BATCH: usize = 500;
/// Messages indexed per second in total, across every account of the process.
const PER_SECOND: usize = 200;
/// How often an account with removals is compacted.
const COMPACT_EVERY: Duration = Duration::from_secs(30 * 60);
/// How often an account that needs a rebuild is reported.
const REPORT_EVERY: Duration = Duration::from_secs(24 * 60 * 60);
/// How often an account waiting for its identifier is noted, at debug level.
const WAIT_NOTE_EVERY: Duration = Duration::from_secs(60 * 60);
/// How often a fault is told again while it stays the same text.
const FAULT_EVERY: Duration = Duration::from_secs(60 * 60);

/// When the loop last told each account of a fault, and of a wait for its
/// identifier. A fault is told when its text changes, and otherwise once per
/// [`FAULT_EVERY`], until the account works again; a wait is noted once per
/// [`WAIT_NOTE_EVERY`].
#[derive(Default)]
pub(super) struct Told {
	failed: std::collections::HashMap<String, (Instant, String)>,
	waiting: std::collections::HashMap<String, Instant>,
}

impl Told {
	/// `account` worked in its last pass: a fault it has next is told at once.
	pub(super) fn worked(&mut self, account: &str) {
		self.failed.remove(account);
	}

	/// Tells one pass of `account` that failed with `error`.
	pub(super) fn fault(&mut self, account: &str, error: &SearchError) {
		let name = crate::log_id::account(account);
		if matches!(error, SearchError::NoIdentifier) {
			if self
				.waiting
				.get(account)
				.is_none_or(|at| at.elapsed() >= WAIT_NOTE_EVERY)
			{
				self.waiting.insert(account.to_string(), Instant::now());
				tracing::debug!(
					event = "search.waiting",
					account = %name,
					"the search index waits for the account's identifier"
				);
			}
			return;
		}
		let text = error.to_string();
		let now = Instant::now();
		if due(self.failed.get(account), &text, now) {
			self.failed.insert(account.to_string(), (now, text.clone()));
			tracing::warn!(
				event = "search.index_failed",
				account = %name,
				"the search index could not be updated: {text}"
			);
		}
	}
}

/// Whether a fault with `text` is told at `now`, given the last one told for
/// its account: a different text is told at once, the same one after
/// [`FAULT_EVERY`].
pub(super) fn due(last: Option<&(Instant, String)>, text: &str, now: Instant) -> bool {
	last.is_none_or(|(at, was)| was != text || now.duration_since(*at) >= FAULT_EVERY)
}

/// Start the indexer. It stops when `drain` starts.
pub fn spawn(drain: Arc<Drain>, data_dir: PathBuf, crypto: MessageCrypto) {
	tokio::spawn(run(drain, data_dir, crypto));
}

/// The indexer loop. Returns when `drain` starts; never mid-write, because a
/// batch is one blocking call that finishes before the next check.
pub async fn run(drain: Arc<Drain>, data_dir: PathBuf, crypto: MessageCrypto) {
	let mut compacted: std::collections::HashMap<String, Instant> = Default::default();
	let mut reported: std::collections::HashMap<String, Instant> = Default::default();
	let mut told = Told::default();
	let mut pace = Pace::default();
	loop {
		tokio::select! {
			() = drain.started() => return,
			() = tokio::time::sleep(TICK) => {}
		}
		if !super::enabled() {
			continue;
		}
		let accounts = blocking({
			let data_dir = data_dir.clone();
			move || list_accounts(&data_dir)
		})
		.await
		.unwrap_or_default();
		for account in accounts {
			if drain.is_draining() {
				return;
			}
			let due = compacted
				.get(&account)
				.is_none_or(|at| at.elapsed() >= COMPACT_EVERY);
			let (outcome, returned) = match blocking({
				let (data_dir, crypto, account, drain, pace) = (
					data_dir.clone(),
					crypto.clone(),
					account.clone(),
					drain.clone(),
					pace,
				);
				// A runtime that shuts down waits for this call: it asks.
				let stop = move || drain.is_draining();
				move || {
					let mut pace = pace;
					let outcome =
						drain_account_until(&data_dir, &account, &crypto, due, &mut pace, &stop);
					(outcome, pace)
				}
			})
			.await
			{
				Ok((outcome, returned)) => (Ok(outcome), returned),
				// The work panicked and the pace went with it.
				Err(error) => (Err(error), Pace::default()),
			};
			pace = returned;
			match outcome {
				Ok(Ok(report)) => {
					// The account works again: a new fault is told at once.
					told.worked(&account);
					if due {
						compacted.insert(account.clone(), Instant::now());
					}
					if report.too_large {
						// Said by the one pass that gives the account up.
						tracing::warn!(
							event = "search.too_large",
							account = %crate::log_id::account(&account),
							"the account is too large to index; its index was removed and a search scans"
						);
					}
					if report.needs_rebuild
						&& reported
							.get(&account)
							.is_none_or(|at| at.elapsed() >= REPORT_EVERY)
					{
						reported.insert(account.clone(), Instant::now());
						tracing::warn!(
							event = "search.needs_rebuild",
							account = %crate::log_id::account(&account),
							"the search index needs a rebuild; a search scans until it is rebuilt"
						);
					}
				}
				Ok(Err(error)) => told.fault(&account, &error),
				Err(_) => {}
			}
		}
	}
}

/// What one pass over an account did.
#[derive(Debug, Default)]
pub struct Report {
	/// Messages indexed in this pass.
	pub indexed: usize,
	/// Whether the account is marked for a rebuild.
	pub needs_rebuild: bool,
	/// Whether this pass found the account too large and removed its index.
	pub too_large: bool,
}

/// Messages a rebuild indexes per pass, so one pass never takes the machine.
const PASS_BUDGET: usize = 2_000;

/// Apply the removals, run a pending rebuild for one bounded pass (starting one
/// when the account is damaged or not yet built), then index the pending
/// messages of `account`, and compact when `compact` is due.
///
/// # Errors
/// When a queue or the index cannot be read or written.
pub fn drain_account(
	data_dir: &Path,
	account: &str,
	crypto: &MessageCrypto,
	compact: bool,
) -> Result<Report, SearchError> {
	let mut pace = Pace::default();
	drain_account_until(data_dir, account, crypto, compact, &mut pace, &|| false)
}

/// [`drain_account`] that returns between two messages once `stop` answers
/// yes. What it has not published stays queued. `pace` is the [`Pace`] of the
/// caller: every account drained with the same one shares its window, so
/// [`PER_SECOND`] holds across them.
pub(super) fn drain_account_until(
	data_dir: &Path,
	account: &str,
	crypto: &MessageCrypto,
	compact: bool,
	pace: &mut Pace,
	stop: &dyn Fn() -> bool,
) -> Result<Report, SearchError> {
	let Ok(name) = AccountName::new(account) else {
		return Ok(Report::default());
	};
	let root = name.root(data_dir)?;
	let path: &Path = root.as_path();
	if super::rebuild::is_disabled(path) || super::rebuild::too_large(path) {
		return Ok(Report::default());
	}
	match pass(data_dir, &root, account, crypto, compact, pace, stop) {
		Err(SearchError::Full) => {
			super::rebuild::give_up(path)?;
			Ok(Report {
				too_large: true,
				..Report::default()
			})
		}
		other => other,
	}
}

/// The work of [`drain_account`] on an account that takes it.
fn pass(
	data_dir: &Path,
	root: &AccountRoot,
	account: &str,
	crypto: &MessageCrypto,
	compact: bool,
	pace: &mut Pace,
	stop: &dyn Fn() -> bool,
) -> Result<Report, SearchError> {
	let path: &Path = root.as_path();
	// An account with no identifier yet waits, and a missing key stops the pass:
	// either way nothing is taken from its queue or its rebuild.
	super::Keying::for_account(root, crypto)?;
	if !super::rebuild::pending(path)
		&& (super::needs_rebuild(path) || !super::rebuild::is_built(path))
	{
		super::rebuild::request(path)?;
	}
	if super::rebuild::pending(path) {
		super::rebuild::run_until(data_dir, root, crypto, PASS_BUDGET, pace, stop)?;
	}
	// What is read from here on is published only at this generation; `None`
	// when the account was turned off or removed meanwhile.
	let Some(mut epoch) = super::epoch(path)? else {
		return Ok(Report::default());
	};
	if stop() {
		return Ok(Report::default());
	}
	let removed = queue::take(path, Lane::Removed)?;
	for batch in removed.chunks(BATCH) {
		if stop() {
			return Ok(Report::default());
		}
		let entries: Vec<Payload> = batch
			.iter()
			.map(|queued| Payload::Tombstone { id: queued.id })
			.collect();
		if !write_batch(root, crypto, &entries, &mut epoch)? {
			return Ok(Report::default());
		}
	}
	queue::finish(path, Lane::Removed)?;
	let pending = queue::take(path, Lane::Pending)?;
	let mut indexed = 0;
	for batch in pending.chunks(BATCH) {
		let key = super::Keying::for_account(root, crypto)?.filter_key(crypto)?;
		let mut entries = Vec::with_capacity(batch.len());
		for queued in batch {
			pace.one(stop);
			if stop() {
				return Ok(Report {
					indexed,
					..Report::default()
				});
			}
			let read = read_text(data_dir, account, crypto, queued);
			entries.extend(payload_of(queued.id, read, &key));
		}
		if !write_batch(root, crypto, &entries, &mut epoch)? {
			return Ok(Report::default());
		}
		indexed += entries.len();
	}
	queue::finish(path, Lane::Pending)?;
	if compact && super::compaction_due(path) {
		let keying = super::Keying::for_account(root, crypto)?;
		super::segments::compact(path, &keying, crypto, stop)?;
	}
	Ok(Report {
		indexed,
		needs_rebuild: super::needs_rebuild(path),
		too_large: false,
	})
}

/// One write of a batch. A damaged index is discarded, the account is marked
/// for a rebuild, and the batch is written again under the new segments.
/// `false` when nothing was written because `epoch` is no longer current: the
/// queue keeps its lines.
fn write_batch(
	root: &AccountRoot,
	crypto: &MessageCrypto,
	entries: &[Payload],
	epoch: &mut Uuid,
) -> Result<bool, SearchError> {
	if entries.is_empty() {
		return Ok(true);
	}
	let path = root.as_path();
	let keying = super::Keying::for_account(root, crypto)?;
	match super::write_payloads_since(path, &keying, crypto, entries, *epoch) {
		Err(SearchError::Damaged) => {
			super::discard(path)?;
			super::segments::mark_rebuild(path)?;
			let Some(fresh) = super::epoch(path)? else {
				return Ok(false);
			};
			*epoch = fresh;
			super::write_payloads_since(path, &keying, crypto, entries, fresh)
		}
		other => other,
	}
}

/// What reading a queued message gave.
pub(super) enum Read {
	/// The message is no longer there.
	Gone,
	/// The message is there and cannot be read or opened now.
	Unread,
	/// The text the index holds for it: every reading the scans make of it
	/// (see `readings`).
	Text(Decoded),
}

/// Read a queued message for the index.
pub(super) fn read_text(
	data_dir: &Path,
	account: &str,
	crypto: &MessageCrypto,
	queued: &Queued,
) -> Read {
	let Some(dir) = crate::imap::mailbox::mailbox_dir(data_dir, account, &queued.mailbox) else {
		return Read::Gone;
	};
	let path = dir.join(format!("{}.eml", queued.id));
	let stored = match read_bounded(data_dir, &path) {
		Ok(Some(stored)) => stored,
		Ok(None) => return Read::Unread,
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Read::Gone,
		Err(_) => return Read::Unread,
	};
	match crypto.decode(&stored) {
		Ok(raw) => Read::Text(Decoded::new(super::readings::indexed_text(&raw))),
		Err(_) => Read::Unread,
	}
}

/// The stored file, or `None`, with nothing read, when its size says the
/// message is past what the index takes.
fn read_bounded(data_dir: &Path, path: &Path) -> std::io::Result<Option<Vec<u8>>> {
	// Room for the envelope around a message of the largest indexed size.
	const MOST: u64 = super::MAX_INDEXED_BYTES as u64 + 64;
	let file = rooted::open(data_dir, path)?;
	let size = file.metadata()?.len();
	if size > MOST {
		return Ok(None);
	}
	let mut stored = Vec::with_capacity(size as usize);
	file.take(MOST + 1).read_to_end(&mut stored)?;
	Ok((stored.len() as u64 <= MOST).then_some(stored))
}

/// The record of what was read: a message that could not be read stays a
/// candidate for every search, and one that is gone gets no record. The text
/// is dropped here.
pub(super) fn payload_of(id: MessageKey, read: Read, key: &ring::hmac::Key) -> Option<Payload> {
	match read {
		Read::Gone => None,
		Read::Unread => Some(Payload::Always { id }),
		Read::Text(text) => Some(payload_for(id, &text, key)),
	}
}

/// Paces the work: at most [`PER_SECOND`] calls to [`Pace::one`] a second. The
/// indexer loop owns one `Pace` for its whole life, so the limit holds across
/// every account it drains.
#[derive(Debug)]
pub(super) struct Pace {
	window: Instant,
	pub(super) count: usize,
}

impl Default for Pace {
	fn default() -> Self {
		Self {
			window: Instant::now(),
			count: 0,
		}
	}
}

impl Pace {
	/// Returns early, without sleeping further, once `stop` answers yes.
	pub(super) fn one(&mut self, stop: &dyn Fn() -> bool) {
		if self.window.elapsed() >= Duration::from_secs(1) {
			self.window = Instant::now();
			self.count = 0;
		}
		if self.count >= PER_SECOND {
			while self.window.elapsed() < Duration::from_secs(1) && !stop() {
				let left = Duration::from_secs(1).saturating_sub(self.window.elapsed());
				std::thread::sleep(left.min(Duration::from_millis(100)));
			}
			self.window = Instant::now();
			self.count = 0;
		}
		self.count += 1;
	}
}

/// The accounts that have a folder under `data_dir/accounts`.
pub fn list_accounts(data_dir: &Path) -> Vec<String> {
	let Ok(entries) = std::fs::read_dir(data_dir.join("accounts")) else {
		return Vec::new();
	};
	entries
		.flatten()
		.filter_map(|entry| entry.file_name().into_string().ok())
		.filter(|name| name != "by-id" && AccountName::new(name).is_ok())
		.collect()
}

/// Run `work` on the blocking pool.
async fn blocking<T, F>(work: F) -> Result<T, tokio::task::JoinError>
where
	T: Send + 'static,
	F: FnOnce() -> T + Send + 'static,
{
	tokio::task::spawn_blocking(work).await
}
