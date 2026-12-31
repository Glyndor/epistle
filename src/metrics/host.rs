//! The figures read from the host: the outbound queue, the filesystem of the
//! data directory and the certificates in service. They are read off the
//! runtime, at most once every [`EVERY`], and shared by every scrape. A figure
//! that cannot be read has no series, rather than a zero.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::watch;

use super::Metrics;
use super::render::{Family, Sample};
use crate::storage::{Budget, FsSpool};

/// The least time between two readings.
const EVERY: Duration = Duration::from_secs(15);

/// The longest a scrape waits for a reading; a longer one is served by a
/// later scrape.
const WAIT: Duration = Duration::from_secs(1);

/// The longest one reading walks the queue.
const WALK: Duration = Duration::from_secs(10);

/// The age past which a reading is not served any more.
const STALE: Duration = Duration::from_secs(300);

/// Most queue entries one reading opens.
const MOST_ENTRIES: usize = 100_000;

/// Most bytes of envelope one reading opens.
const MOST_BYTES: usize = 256 * 1024 * 1024;

/// The names the certificates in service answer for, each with its expiry in
/// Unix seconds.
type Certificates = Box<dyn Fn() -> Vec<(String, i64)> + Send + Sync>;

/// The entries of the queue by state, and their pending recipients. An entry
/// with no recipient pending, and no hold placed on it, is in no state.
#[derive(Debug, Clone, Copy, Default)]
struct Counts {
	ready: u64,
	deferred: u64,
	held: u64,
	recipients: u64,
}

#[derive(Debug, Clone, Default)]
struct Reading {
	/// Absent when the queue was not read whole, or holds an entry that cannot
	/// be read.
	counts: Option<Counts>,
	/// Age of the oldest entry in seconds, `0` for an empty queue.
	oldest: Option<u64>,
	/// Free and total bytes.
	disk: Option<(u64, u64)>,
	certificates: BTreeMap<String, u64>,
}

#[derive(Debug, Default)]
pub(super) struct Cache {
	/// When the last reading began.
	began: Option<Instant>,
	/// Closed once that reading is stored.
	pub(super) done: Option<watch::Receiver<()>>,
	reading: Option<(Instant, Reading)>,
}

/// Where the figures come from, and the last ones read.
pub(crate) struct Host {
	spool: FsSpool,
	data_dir: PathBuf,
	certificates: Certificates,
	wait: Duration,
	walk: Duration,
	budget: (usize, usize),
	cache: Mutex<Cache>,
}

impl std::fmt::Debug for Host {
	fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		formatter
			.debug_struct("Host")
			.field("data_dir", &self.data_dir)
			.finish_non_exhaustive()
	}
}

impl Host {
	pub(crate) fn new(
		spool: FsSpool,
		data_dir: PathBuf,
		certificates: impl Fn() -> Vec<(String, i64)> + Send + Sync + 'static,
	) -> Self {
		Self {
			spool,
			data_dir,
			certificates: Box::new(certificates),
			wait: WAIT,
			walk: WALK,
			budget: (MOST_ENTRIES, MOST_BYTES),
			cache: Mutex::default(),
		}
	}

	/// Wait up to `wait` for a reading, and open at most `entries` entries.
	#[cfg(test)]
	pub(super) fn with_bounds(mut self, wait: Duration, entries: usize) -> Self {
		self.wait = wait;
		self.budget.0 = entries;
		self
	}

	/// Stop walking the queue after `walk`.
	#[cfg(test)]
	pub(super) fn with_walk(mut self, walk: Duration) -> Self {
		self.walk = walk;
		self
	}

	pub(super) fn cache(&self) -> std::sync::MutexGuard<'_, Cache> {
		self.cache.lock().unwrap_or_else(PoisonError::into_inner)
	}

	/// Start a reading when the last one is [`EVERY`] old at `now` and none is
	/// running, and wait a moment for the one in progress.
	pub(super) async fn refresh(self: &Arc<Self>, now: Instant) {
		let done = {
			let mut cache = self.cache();
			let running = cache
				.done
				.as_ref()
				.is_some_and(|done| done.has_changed().is_ok());
			let due = cache
				.began
				.is_none_or(|began| now.saturating_duration_since(began) >= EVERY);
			if due && !running {
				let (sender, receiver) = watch::channel(());
				let host = Arc::clone(self);
				tokio::task::spawn_blocking(move || {
					let reading = host.read();
					host.cache().reading = Some((now, reading));
					drop(sender);
				});
				cache.began = Some(now);
				cache.done = Some(receiver);
			}
			cache.done.clone()
		};
		if let Some(mut done) = done {
			// Nothing is ever sent: the wait ends when the sender is dropped.
			let _ = tokio::time::timeout(self.wait, done.changed()).await;
		}
	}

	/// Blocking.
	fn read(&self) -> Reading {
		let now = SystemTime::now()
			.duration_since(UNIX_EPOCH)
			.map_or(0, |elapsed| elapsed.as_secs());
		let mut reading = Reading {
			disk: crate::smtp::diskspace::usage(&self.data_dir),
			certificates: (self.certificates)()
				.into_iter()
				.filter_map(|(name, expiry)| Some((name, u64::try_from(expiry).ok()?)))
				.collect(),
			..Reading::default()
		};
		self.read_queue(&mut reading, now);
		reading
	}

	/// Walk the queue without the spool lock and without writing to it. A
	/// listing past the budget or the deadline gives nothing. Past them while
	/// the entries are read, or with an entry that cannot be read, only the
	/// oldest entry is known: the ids sort by age, and a count of part of the
	/// queue would pass for the whole of it.
	fn read_queue(&self, reading: &mut Reading, now: u64) {
		let started = Instant::now();
		let mut budget = Budget::new(self.budget.0, self.budget.1);
		let deadline = started + self.walk;
		let Ok(Some(listed)) = self.spool.list_within(budget.entries(), deadline) else {
			return;
		};
		reading.oldest = match listed.first() {
			None => Some(0),
			Some(id) => id
				.get_timestamp()
				.map(|made| now.saturating_sub(made.to_unix().0)),
		};
		let mut counts = Counts::default();
		let mut unreadable = false;
		let mut ids = listed.into_iter();
		while !budget.is_spent() && started.elapsed() < self.walk {
			let Some(id) = ids.next() else { break };
			let envelope = match self.spool.load_envelope_read_only_within(id, &mut budget) {
				Ok(envelope) => envelope,
				// Delivered or removed since the listing.
				Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
				Err(_) => {
					unreadable = true;
					continue;
				}
			};
			let pending = envelope.pending().len() as u64;
			counts.recipients += pending;
			if envelope.has_real_hold() {
				counts.held += 1;
			} else if pending == 0 {
				// Kept for a report or an outcome still owed.
			} else if envelope.due(now).is_empty() {
				counts.deferred += 1;
			} else {
				counts.ready += 1;
			}
		}
		let whole = ids.next().is_none();
		if whole && !unreadable {
			reading.counts = Some(counts);
		}
	}

	/// The series of the last reading.
	fn families(&self) -> Vec<Family> {
		let reading = match &self.cache().reading {
			Some((taken, reading)) if taken.elapsed() < STALE => reading.clone(),
			_ => return Vec::new(),
		};
		let mut families = Vec::new();
		let mut single = |name, help, value: Option<u64>| {
			if let Some(value) = value {
				families.push(Family::gauge(name, help, vec![Sample::plain(value)]));
			}
		};
		single(
			"mail_queue_recipients",
			"Recipients the outbound queue still has to deliver to.",
			reading.counts.map(|counts| counts.recipients),
		);
		single(
			"mail_queue_oldest_seconds",
			"Age of the oldest queued message; 0 with an empty queue.",
			reading.oldest,
		);
		single(
			"mail_disk_free_bytes",
			"Bytes free to the server on the filesystem of the data directory.",
			reading.disk.map(|(free, _)| free),
		);
		single(
			"mail_disk_size_bytes",
			"Size of the filesystem of the data directory.",
			reading.disk.map(|(_, size)| size),
		);
		if let Some(counts) = reading.counts {
			let samples = [
				("ready", counts.ready),
				("deferred", counts.deferred),
				("held", counts.held),
			]
			.into_iter()
			.map(|(state, count)| {
				Sample::new(BTreeMap::from([("state", state.to_string())]), count)
			})
			.collect();
			families.push(Family::gauge(
				"mail_queue_messages",
				"Messages in the outbound queue by state; one with no recipient pending is in none.",
				samples,
			));
		}
		if !reading.certificates.is_empty() {
			let samples = reading
				.certificates
				.into_iter()
				.map(|(name, expiry)| Sample::new(BTreeMap::from([("name", name)]), expiry))
				.collect();
			families.push(Family::gauge(
				"mail_tls_certificate_expiry_seconds",
				"When the certificate served for the name expires, in Unix seconds.",
				samples,
			));
		}
		families
	}
}

impl Metrics {
	/// Attach the host the running server reads its figures from. Only the
	/// first one is kept.
	pub(crate) fn attach_host(&self, host: Host) {
		let _ = self.host.set(Arc::new(host));
	}

	/// Bring the figures of the host up to date, for a scrape that follows.
	pub(crate) async fn refresh_host(&self) {
		if let Some(host) = self.host.get() {
			host.refresh(Instant::now()).await;
		}
	}

	/// The series of the host; none before one is attached.
	pub(super) fn host_families(&self) -> Vec<Family> {
		self.host
			.get()
			.map_or_else(Vec::new, |host| host.families())
	}
}
