//! The threads of one account, on disk and in memory (see [`super::cache`]),
//! reached only under `.threads_lock`.
//!
//! `.threads` holds one `{email} {thread}` line per message, in the order the
//! threads were saved. It is identifiers only and the one record of them: it
//! cannot be worked out again. `.thread_keys` holds what finds the thread of
//! a message that arrives (see [`super::keys`]) and can be rebuilt from the
//! messages.
//!
//! No message directory is listed while the lock is held: what needs a
//! listing gives the lock up, lists, and takes it again. The wait for the lock
//! and the work under it hand the runtime worker over.

use std::collections::{HashMap, HashSet};
use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

use uuid::Uuid;

use super::cache::{self, Cache, Complete};
use super::disk::{self, Marks};
use super::keys::{self, Keys};
use super::pending;
pub(super) use super::wait::Wait;
use crate::storage::MessageCrypto;
use crate::util::blocking::may_block;
use crate::util::fs_walk::rooted_write;
use crate::util::path_component::{AccountName, AccountRoot};

pub(super) const FILE: &str = ".threads";
pub(super) const KEY_FILE: &str = ".thread_keys";
pub(super) const LOCK: &str = ".threads_lock";

/// The list of message files is taken and records of messages that are gone
/// are dropped once this many records were saved since the last time.
const COMPACT_SLACK: usize = 4096;
/// Records of messages that are gone which are kept, the newest, so that
/// `Thread/changes` can still name the thread of a destroyed message.
pub(super) const KEPT_GONE: usize = 20_000;

/// How long a message made just now is not judged gone by a listing: its
/// thread is saved before its file is renamed into place.
pub(super) const PENDING_GRACE: Duration = Duration::from_secs(3600);
/// Accounts whose threads stay in memory.
pub(super) const MAX_CACHED: usize = 256;

#[cfg(not(test))]
fn compact_slack() -> usize {
	COMPACT_SLACK
}

/// [`COMPACT_SLACK`], until a test asks for compactions it can reach.
#[cfg(test)]
pub(super) static TEST_SLACK: std::sync::atomic::AtomicUsize =
	std::sync::atomic::AtomicUsize::new(COMPACT_SLACK);

#[cfg(test)]
fn compact_slack() -> usize {
	TEST_SLACK.load(std::sync::atomic::Ordering::Relaxed)
}

/// A message whose read failed is read again once this long has passed.
const RETRY_AFTER: Duration = Duration::from_secs(60);

/// The locked threads of one account.
pub(super) struct Store<'a> {
	cache: &'a mut Cache,
	pub(super) root: &'a AccountRoot,
	account: &'a str,
	pub(super) crypto: &'a MessageCrypto,
	wait: &'a Wait,
	saved: bool,
}

/// What reading the message of a record without keys gave: its keys, `None`
/// for a message that is gone, or an error for one that cannot be read.
type Found = Vec<(Uuid, Result<Option<Keys>, ()>)>;

/// Run `work` with the threads of the account, current and locked. The file
/// lock is taken before the cache's mutex and never waited for while the mutex
/// is held. The runtime worker is handed over for the wait and the work.
pub(super) fn with<T>(
	data_dir: &Path,
	account: &str,
	crypto: &MessageCrypto,
	wait: &Wait,
	work: impl FnOnce(&mut Store<'_>) -> io::Result<T>,
) -> io::Result<T> {
	with_at(data_dir, account, crypto, wait, Instant::now(), work)
}

/// [`with`] as at `now`, which decides whether a message whose read failed is
/// read again in this call.
pub(super) fn with_at<T>(
	data_dir: &Path,
	account: &str,
	crypto: &MessageCrypto,
	wait: &Wait,
	now: Instant,
	work: impl FnOnce(&mut Store<'_>) -> io::Result<T>,
) -> io::Result<T> {
	may_block(|| {
		let root = AccountName::new(account)?.root(data_dir)?;
		std::fs::create_dir_all(root.as_path())?;
		let lock = rooted_write::open_lock(data_dir, &root.file(LOCK)?)?;
		let lease = cache::CACHES.lease(root.as_path());
		let mut found: Option<Found> = None;
		let (result, due) = loop {
			wait.lock(&lock)?;
			#[cfg(test)]
			let _held = disk::counts::held();
			let mut cache = lease.lock();
			let mut store = Store {
				cache: &mut cache,
				root: &root,
				account,
				crypto,
				wait,
				saved: false,
			};
			store.refresh()?;
			if found.is_none() && store.cache.rebuild_due {
				let unkeyed = store.unkeyed(now);
				if !unkeyed.is_empty() {
					drop(cache);
					lock.unlock()?;
					#[cfg(test)]
					drop(_held);
					found = Some(read_keys(&root, &unkeyed, crypto));
					continue;
				}
			}
			store.take_in(found.take().unwrap_or_default(), now)?;
			store.fold_copies()?;
			let result = work(&mut store);
			break (result, store.compaction_due());
		};
		if let Some((generation, before)) = due {
			// The thread is saved: a failure here changes nothing of it.
			let compacted = lock.unlock().and_then(|()| {
				let stored = disk::walk(&root);
				wait.lock(&lock)?;
				#[cfg(test)]
				let _held = disk::counts::held();
				let mut cache = lease.lock();
				let mut store = Store {
					cache: &mut cache,
					root: &root,
					account,
					crypto,
					wait,
					saved: false,
				};
				store.refresh()?;
				// Replaced meanwhile: the listing says nothing of it.
				if store.cache.records.generation() != generation {
					return Ok(());
				}
				store.compact(&stored, before, KEPT_GONE, PENDING_GRACE)
			});
			if let Err(error) = compacted {
				tracing::warn!(
					%error,
					account = %crate::log_id::account(account),
					"could not compact the threads of an account"
				);
			}
		}
		result
	})
}

/// The keys of the messages of `ids`, read without the lock. A message a
/// failed listing may lack is left out.
fn read_keys(root: &AccountRoot, ids: &[Uuid], crypto: &MessageCrypto) -> Found {
	let stored = disk::walk(root);
	ids.iter()
		.filter_map(|&id| {
			let found = match stored.messages.get(&id) {
				Some(path) => disk::read(root.data_dir(), path, crypto)
					.map(|raw| Some(Keys::of(&raw).trimmed()))
					.map_err(drop),
				None if stored.failed.is_some() => return None,
				None => Ok(None),
			};
			Some((id, found))
		})
		.collect()
}

impl Store<'_> {
	/// The saved thread of `id`.
	pub(super) fn get(&self, id: Uuid) -> Option<Uuid> {
		self.cache.threads.get(&id).copied()
	}

	pub(super) fn all(&self) -> HashMap<Uuid, Uuid> {
		self.cache.threads.clone()
	}

	pub(super) fn copies(&self) -> HashMap<Uuid, Uuid> {
		self.cache.copies.clone()
	}

	/// Whether every message of directories that look like `marks` has its
	/// record.
	pub(super) fn is_complete(&self, marks: Option<&Marks>) -> bool {
		self.cache.complete.as_ref().is_some_and(|complete| {
			marks == Some(&complete.marks)
				&& complete.generation == self.cache.records.generation()
				&& complete.records <= self.cache.order.len()
		})
	}

	pub(super) fn set_complete(&mut self, marks: Marks) {
		self.cache.complete = Some(Complete {
			marks,
			generation: self.cache.records.generation().to_string(),
			records: self.cache.order.len(),
		});
	}

	/// Take in what the files hold beyond what is in memory.
	fn refresh(&mut self) -> io::Result<()> {
		let cold =
			!self.cache.records.current(self.root)? || !self.cache.lookup.current(self.root)?;
		if cold {
			self.cache.reset();
		}
		let (records, note) = self.cache.records.read_new(self.root)?;
		let (lines, _) = self.cache.lookup.read_new(self.root)?;
		if cold {
			self.cache.reloaded(note);
		}
		let mut arrived: HashMap<Uuid, Option<Keys>> = HashMap::new();
		let mut stale = false;
		for (place, line) in lines {
			match keys::parse(&line, self.account, self.crypto) {
				Some(parsed) => {
					stale |= !parsed.current;
					self.cache.keyed.insert(parsed.id, place);
					arrived.insert(parsed.id, parsed.keys);
				}
				None => stale = true,
			}
		}
		for (_, line) in records {
			let ids = line.split_once(' ').and_then(|(id, thread)| {
				Some((Uuid::parse_str(id).ok()?, Uuid::parse_str(thread).ok()?))
			});
			if let Some((id, thread)) = ids {
				self.cache.add(id, thread);
				let keys = match arrived.get(&id) {
					Some(keys) => keys.clone(),
					None => self.stored_keys(id)?,
				};
				if let Some(keys) = keys {
					self.cache.index(id, &keys);
				}
			}
		}
		// Sealed again after the key or the setting changed.
		if stale {
			self.rewrite_lookup()?;
		}
		Ok(())
	}

	/// The keys of `id` as the lookup file holds them.
	fn stored_keys(&self, id: Uuid) -> io::Result<Option<Keys>> {
		let Some(&place) = self.cache.keyed.get(&id) else {
			return Ok(None);
		};
		let line = self.cache.lookup.line_at(self.root, place)?;
		Ok(keys::parse(&line, self.account, self.crypto).and_then(|parsed| parsed.keys))
	}

	/// The records whose keys the lookup file lacks and that may be read at
	/// `now`: one whose read failed waits for [`RETRY_AFTER`] after it.
	fn unkeyed(&self, now: Instant) -> Vec<Uuid> {
		self.cache
			.order
			.iter()
			.filter(|id| {
				!self.cache.keyed.contains_key(id)
					&& self
						.cache
						.unreadable
						.get(id)
						.is_none_or(|failed| now.saturating_duration_since(*failed) >= RETRY_AFTER)
			})
			.copied()
			.collect()
	}

	/// Save the keys worked out from the messages. A message whose read failed
	/// stays unkeyed, and the next pass that finds it due reads it again.
	fn take_in(&mut self, found: Found, now: Instant) -> io::Result<()> {
		self.cache.rebuild_due = false;
		let mut text = String::new();
		let mut added = Vec::new();
		for (id, keys) in found {
			if !self.cache.threads.contains_key(&id) || self.cache.keyed.contains_key(&id) {
				continue;
			}
			let Ok(keys) = keys else {
				self.cache.unreadable.insert(id, now);
				continue;
			};
			self.cache.unreadable.remove(&id);
			added.push((id, text.len() as u64, keys.clone()));
			text.push_str(&keys::line(id, keys.as_ref(), self.account, self.crypto)?);
		}
		// Passes go on while a failed read waits to be tried again.
		self.cache.rebuild_due = !self.cache.unreadable.is_empty();
		if added.is_empty() {
			return Ok(());
		}
		let start = self.cache.lookup.append(self.root, &text, false)?;
		for (id, place, keys) in added {
			self.cache.keyed.insert(id, start + place);
			if let Some(keys) = keys {
				self.cache.index(id, &keys);
			}
		}
		Ok(())
	}

	/// The lines of the lookup file, by the place each starts at.
	fn lookup_lines(&self) -> io::Result<HashMap<u64, String>> {
		Ok(self.cache.lookup.read_all(self.root)?.into_iter().collect())
	}

	/// Write the lines of the recorded messages again, as written now.
	fn rewrite_lookup(&mut self) -> io::Result<()> {
		let lines = self.lookup_lines()?;
		let mut text = String::new();
		let mut places = HashMap::new();
		for id in &self.cache.order {
			let parsed = self
				.cache
				.keyed
				.get(id)
				.and_then(|place| lines.get(place))
				.and_then(|line| keys::parse(line, self.account, self.crypto));
			if let Some(parsed) = parsed {
				places.insert(*id, text.len() as u64);
				text.push_str(&keys::line(
					*id,
					parsed.keys.as_ref(),
					self.account,
					self.crypto,
				)?);
			}
		}
		let start = self.cache.lookup.replace(self.root, &text, 0)?;
		for place in places.values_mut() {
			*place += start;
		}
		self.cache.keyed = places;
		Ok(())
	}

	/// Turn the noted copies whose source has a thread into records.
	pub(super) fn fold_copies(&mut self) -> io::Result<()> {
		self.cache.copies.clear();
		let (root, wait) = (self.root, self.wait);
		pending::drain(root, wait, |copy, source| {
			if self.get(copy).is_some() {
				return Ok(false);
			}
			match self.get(source) {
				Some(thread) => {
					let keys = self.stored_keys(source)?;
					self.save(copy, thread, keys)?;
					Ok(false)
				}
				None => {
					self.cache.copies.insert(copy, source);
					Ok(true)
				}
			}
		})
	}

	/// Forget the noted copies whose source has no thread and no message left
	/// to get one from.
	pub(super) fn drop_orphans(&mut self, live: impl Fn(Uuid) -> bool) -> io::Result<()> {
		pending::drain(self.root, self.wait, |_, source| {
			Ok(self.get(source).is_some() || live(source))
		})
	}

	/// The thread of `id`, saving one if it has none: that of the message it
	/// is a copy of, else the one its header joins, else its own. `keys` is
	/// `None` for a message that cannot be read.
	pub(super) fn assign(&mut self, id: Uuid, keys: Option<&Keys>) -> io::Result<Uuid> {
		if let Some(thread) = self.get(id) {
			return Ok(thread);
		}
		let thread = self
			.cache
			.copies
			.get(&id)
			.and_then(|source| self.get(*source))
			.or_else(|| keys.and_then(|keys| self.cache.join(keys)))
			.unwrap_or(id);
		self.save(id, thread, keys.map(|keys| keys.clone().trimmed()))?;
		Ok(thread)
	}

	/// Save the thread of a copy of `source`, which has one. A message that
	/// already has a saved thread keeps it, and nothing is written.
	pub(super) fn inherit(&mut self, id: Uuid, source: Uuid, raw: &[u8]) -> io::Result<Uuid> {
		if let Some(thread) = self.get(id) {
			return Ok(thread);
		}
		let thread = self.assign(source, Some(&Keys::of(raw)))?;
		self.save(id, thread, Some(Keys::of(raw).trimmed()))?;
		Ok(thread)
	}

	/// The keys go first, so a record on disk has them. A record without them
	/// gets them from its message the next time the files are read.
	fn save(&mut self, id: Uuid, thread: Uuid, keys: Option<Keys>) -> io::Result<()> {
		let mut place = None;
		if let Some(keys) = &keys {
			let line = keys::line(id, Some(keys), self.account, self.crypto)?;
			place = Some(self.cache.lookup.append(self.root, &line, false)?);
		}
		self.cache
			.records
			.append(self.root, &format!("{id} {thread}\n"), true)?;
		if let Some(place) = place {
			self.cache.keyed.insert(id, place);
		}
		self.cache.add(id, thread);
		if let Some(keys) = &keys {
			self.cache.index(id, keys);
		}
		self.saved = true;
		Ok(())
	}

	/// The generation and the number of the records, when so many were saved
	/// that the files are to be listed again.
	fn compaction_due(&mut self) -> Option<(String, usize)> {
		let records = self.cache.order.len();
		if !self.saved || records <= self.cache.listed_at + compact_slack() {
			return None;
		}
		self.cache.listed_at = records;
		Some((self.cache.records.generation().to_string(), records))
	}

	/// Drop the oldest records of messages that are gone, beyond `kept`. A
	/// record goes only when two listings in a row find no message for it: a
	/// message being stored or moved while one listing runs stays. `stored`
	/// is a listing made after the first `before` records were saved; only
	/// those are judged by it. A message made less than `grace` ago is not
	/// judged: its thread is saved before its file is renamed into place.
	pub(super) fn compact(
		&mut self,
		stored: &disk::Stored,
		before: usize,
		kept: usize,
		grace: Duration,
	) -> io::Result<()> {
		if let Some(error) = &stored.failed {
			return Err(io::Error::new(error.kind(), error.to_string()));
		}
		let gone: Vec<Uuid> = self
			.cache
			.order
			.iter()
			.take(before)
			.filter(|id| !stored.messages.contains_key(id) && !made_within(**id, grace))
			.copied()
			.collect();
		let dropped: HashSet<Uuid> = gone
			.iter()
			.take(gone.len().saturating_sub(kept))
			.filter(|id| self.cache.missed.contains(id))
			.copied()
			.collect();
		self.cache.missed = gone
			.into_iter()
			.filter(|id| !dropped.contains(id))
			.collect();
		if dropped.is_empty() {
			return Ok(());
		}
		self.drop_records(&dropped)
	}

	/// Take the records of `dropped` out of the cache and of both files.
	fn drop_records(&mut self, dropped: &HashSet<Uuid>) -> io::Result<()> {
		let mut text = String::new();
		let cache = &mut *self.cache;
		cache.order.retain(|id| !dropped.contains(id));
		for id in dropped {
			cache.threads.remove(id);
			cache.keyed.remove(id);
		}
		for id in &cache.order {
			text.push_str(&format!("{id} {}\n", cache.threads[id]));
		}
		cache.listed_at = cache.order.len();
		cache.records.replace(self.root, &text, cache.order.len())?;
		cache.clear_index();
		let lines = self.lookup_lines()?;
		for id in self.cache.order.clone() {
			let parsed = self
				.cache
				.keyed
				.get(&id)
				.and_then(|place| lines.get(place))
				.and_then(|line| keys::parse(line, self.account, self.crypto));
			if let Some(keys) = parsed.and_then(|parsed| parsed.keys) {
				self.cache.index(id, &keys);
			}
		}
		self.rewrite_lookup()
	}

	/// Take back the thread saved for `id`, a message that was not stored. A
	/// thread that is not saved is left as it is.
	pub(super) fn forget(&mut self, id: Uuid) -> io::Result<()> {
		if !self.cache.threads.contains_key(&id) {
			return Ok(());
		}
		self.drop_records(&HashSet::from([id]))
	}

	/// [`Store::compact`] with a listing made now and no grace.
	#[cfg(test)]
	pub(super) fn compact_now(&mut self, kept: usize) -> io::Result<()> {
		let stored = disk::walk(self.root);
		self.compact(&stored, usize::MAX, kept, Duration::ZERO)
	}
}

/// Whether the message `id` was made, by its UUIDv7 time, less than `grace`
/// ago. An id that is not a UUIDv7 is never within grace.
fn made_within(id: Uuid, grace: Duration) -> bool {
	let Some(timestamp) = id.get_timestamp() else {
		return false;
	};
	let (secs, nanos) = timestamp.to_unix();
	let made = std::time::UNIX_EPOCH + Duration::new(secs, nanos);
	match std::time::SystemTime::now().duration_since(made) {
		Ok(age) => age < grace,
		Err(_) => true,
	}
}

/// Forget what is held in memory, as a restart does.
#[cfg(test)]
pub(crate) fn forget_cache() {
	cache::CACHES.clear();
}

/// The wait this thread had left when it last found a lock busy.
#[cfg(test)]
pub(super) mod busy {
	thread_local! {
		pub(in super::super) static LAST: std::cell::Cell<Option<std::time::Duration>> =
			const { std::cell::Cell::new(None) };
	}
}
