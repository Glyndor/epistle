//! What is kept in memory of the threads of the accounts, and how much of it.
//!
//! One account is reached through a [`Lease`]. When a lease ends, the accounts
//! used the longest ago leave memory until all that is kept together is within
//! the bound; an account in use stays. One that alone passes the bound drops
//! its index as soon as nothing uses it, and reads it again the next time.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError, TryLockError};
use std::time::Instant;

use uuid::Uuid;

use super::disk::Marks;
use super::keys::Keys;
use super::log::Log;
use super::store::{FILE, KEY_FILE, MAX_CACHED};
use crate::imap::session::thread_references::msgid::Key;

/// Records and index entries kept for all the accounts together. A record
/// takes up to about 170 bytes and an index entry 120, so this stays under
/// about 64 MB.
const CACHE_ENTRIES: usize = 350_000;

/// That the records of an account covered every message of the directories
/// marked.
#[derive(Debug)]
pub(super) struct Complete {
	pub(super) marks: Marks,
	/// The generation of the records file and how many records it held.
	pub(super) generation: String,
	pub(super) records: usize,
}

/// What a dropped index leaves behind for when the files are read again.
#[derive(Debug)]
struct Seen {
	records: String,
	lookup: String,
	listed_at: usize,
}

pub(super) struct Cache {
	pub(super) records: Log,
	pub(super) lookup: Log,
	pub(super) threads: HashMap<Uuid, Uuid>,
	/// The recorded messages, the oldest record first.
	pub(super) order: Vec<Uuid>,
	/// Where in the lookup file the keys of a message are. The keys
	/// themselves are kept only as index entries.
	pub(super) keyed: HashMap<Uuid, u64>,
	/// (message id, subject) to the thread, and whether the account holds the
	/// message of that id rather than only a reference to it.
	index: HashMap<(Key, Key), (Uuid, bool)>,
	/// Copies whose source has no thread yet.
	pub(super) copies: HashMap<Uuid, Uuid>,
	/// Records the last listing found no message for.
	pub(super) missed: HashSet<Uuid>,
	/// Records without keys whose message could not be read, with the moment
	/// of the last failed read.
	pub(super) unreadable: HashMap<Uuid, Instant>,
	/// Records there were when the files were last listed.
	pub(super) listed_at: usize,
	/// Records may lack keys that their messages can give.
	pub(super) rebuild_due: bool,
	pub(super) complete: Option<Complete>,
	seen: Option<Seen>,
}

impl Cache {
	fn new() -> Self {
		Self {
			records: Log::new(FILE, "threads 1"),
			lookup: Log::new(KEY_FILE, "thread-keys 1").absent_when_damaged(),
			threads: HashMap::new(),
			order: Vec::new(),
			keyed: HashMap::new(),
			index: HashMap::new(),
			copies: HashMap::new(),
			missed: HashSet::new(),
			unreadable: HashMap::new(),
			listed_at: 0,
			rebuild_due: false,
			complete: None,
			seen: None,
		}
	}

	/// Drop what the files hold, to read it again. What no file holds stays.
	pub(super) fn reset(&mut self) {
		let old = std::mem::replace(self, Self::new());
		self.seen = if old.records.generation().is_empty() {
			old.seen
		} else {
			Some(Seen {
				records: old.records.generation().to_string(),
				lookup: old.lookup.generation().to_string(),
				listed_at: old.listed_at,
			})
		};
		self.missed = old.missed;
		self.unreadable = old.unreadable;
		self.complete = old.complete;
	}

	/// Take up, after the files were read again, what was known of them.
	/// `note` is the record count of the header.
	pub(super) fn reloaded(&mut self, note: usize) {
		self.listed_at = note;
		self.rebuild_due = true;
		let Some(seen) = &self.seen else { return };
		if seen.records == self.records.generation() {
			self.listed_at = note.max(seen.listed_at);
		}
		if seen.lookup != self.lookup.generation() {
			self.unreadable.clear();
		}
	}

	pub(super) fn add(&mut self, id: Uuid, thread: Uuid) {
		if self.threads.insert(id, thread).is_none() {
			self.order.push(id);
		}
	}

	/// Make the message `id`, which has a record, findable by its keys.
	pub(super) fn index(&mut self, id: Uuid, keys: &Keys) {
		let Some(&thread) = self.threads.get(&id) else {
			return;
		};
		if let Some(own) = keys.own {
			let held = self
				.index
				.entry((own, keys.subject))
				.or_insert((thread, true));
			if !held.1 {
				*held = (thread, true);
			}
		}
		for reference in &keys.references {
			self.index
				.entry((*reference, keys.subject))
				.or_insert((thread, false));
		}
	}

	pub(super) fn clear_index(&mut self) {
		self.index.clear();
	}

	/// The thread a message with these keys joins: that of the first message
	/// it references that the account holds, else one that already knows one
	/// of its ids, which covers a parent that arrives after its replies.
	pub(super) fn join(&self, keys: &Keys) -> Option<Uuid> {
		let found = |id: &Key| self.index.get(&(*id, keys.subject));
		keys.references
			.iter()
			.find_map(|id| found(id).filter(|entry| entry.1))
			.or_else(|| keys.own.iter().chain(&keys.references).find_map(found))
			.map(|entry| entry.0)
	}

	/// What this account counts against the bound.
	fn weight(&self) -> usize {
		self.threads.len()
			+ self.index.len()
			+ self.copies.len()
			+ self.missed.len()
			+ self.unreadable.len()
			+ self.complete.as_ref().map_or(0, |it| it.marks.len())
	}
}

type Slot = Arc<Mutex<Cache>>;

struct Entry {
	slot: Slot,
	weight: usize,
	used: u64,
}

#[derive(Default)]
struct Held {
	accounts: HashMap<PathBuf, Entry>,
	clock: u64,
}

impl Held {
	/// The account not in use that was used the longest ago, among those
	/// `wanted`.
	fn oldest(&self, wanted: impl Fn(&Path, &Entry) -> bool) -> Option<PathBuf> {
		self.accounts
			.iter()
			.filter(|(path, entry)| Arc::strong_count(&entry.slot) == 1 && wanted(path, entry))
			.min_by_key(|(_, entry)| entry.used)
			.map(|(path, _)| path.clone())
	}
}

pub(super) struct Registry {
	held: Mutex<Held>,
	bound: usize,
}

pub(super) static CACHES: LazyLock<Registry> = LazyLock::new(|| Registry::new(CACHE_ENTRIES));

#[cfg(test)]
thread_local! {
	static USED: std::cell::RefCell<HashSet<PathBuf>> = Default::default();
}

impl Registry {
	pub(super) fn new(bound: usize) -> Self {
		Self {
			held: Mutex::default(),
			bound,
		}
	}

	fn held(&self) -> MutexGuard<'_, Held> {
		self.held.lock().unwrap_or_else(PoisonError::into_inner)
	}

	/// Use the account at `path`, keeping it in memory meanwhile.
	pub(super) fn lease(&self, path: &Path) -> Lease<'_> {
		#[cfg(test)]
		USED.with_borrow_mut(|used| used.insert(path.to_path_buf()));
		let mut held = self.held();
		if held.accounts.len() >= MAX_CACHED
			&& !held.accounts.contains_key(path)
			&& let Some(other) = held.oldest(|_, _| true)
		{
			held.accounts.remove(&other);
		}
		held.clock += 1;
		let used = held.clock;
		let entry = held
			.accounts
			.entry(path.to_path_buf())
			.or_insert_with(|| Entry {
				slot: Arc::new(Mutex::new(Cache::new())),
				weight: 0,
				used,
			});
		entry.used = used;
		let slot = entry.slot.clone();
		Lease {
			registry: self,
			path: path.to_path_buf(),
			slot,
		}
	}

	/// Count what `slot` holds now and make room for it.
	fn settle(&self, path: &Path, slot: &Slot) {
		let weight = match slot.try_lock() {
			Ok(cache) => cache.weight(),
			Err(TryLockError::Poisoned(cache)) => cache.into_inner().weight(),
			// Whoever holds it settles it.
			Err(TryLockError::WouldBlock) => return,
		};
		let own = self.bound;
		#[cfg(test)]
		let own = own_bound::OWN.get().unwrap_or(own);
		let mut held = self.held();
		let Some(entry) = held
			.accounts
			.get_mut(path)
			.filter(|entry| Arc::ptr_eq(&entry.slot, slot))
		else {
			return;
		};
		entry.weight = weight;
		// The registry and the lease that ends: nothing else uses it.
		if weight > own
			&& Arc::strong_count(slot) == 2
			&& let Ok(mut cache) = slot.try_lock()
		{
			cache.reset();
			entry.weight = cache.weight();
		}
		loop {
			// One over the bound on its own is in use, and leaves by itself.
			let total: usize = held
				.accounts
				.values()
				.map(|entry| entry.weight)
				.filter(|weight| *weight <= self.bound)
				.sum();
			if total <= self.bound {
				break;
			}
			let Some(other) = held.oldest(|other, entry| {
				other != path && entry.weight > 0 && entry.weight <= self.bound
			}) else {
				break;
			};
			held.accounts.remove(&other);
		}
	}

	/// Whether the account at `path` is in memory.
	#[cfg(test)]
	pub(super) fn holds(&self, path: &Path) -> bool {
		self.held().accounts.contains_key(path)
	}

	/// Forget the accounts this thread has used: the tests that run beside
	/// this one keep theirs.
	#[cfg(test)]
	pub(super) fn clear(&self) {
		USED.with_borrow(|used| {
			self.held().accounts.retain(|path, _| !used.contains(path));
		});
	}
}

pub(super) struct Lease<'a> {
	registry: &'a Registry,
	path: PathBuf,
	slot: Slot,
}

impl Lease<'_> {
	/// Only ever taken with the thread lock of the account held.
	pub(super) fn lock(&self) -> MutexGuard<'_, Cache> {
		self.slot.lock().unwrap_or_else(PoisonError::into_inner)
	}
}

impl Drop for Lease<'_> {
	fn drop(&mut self) {
		self.registry.settle(&self.path, &self.slot);
	}
}

/// The bound one account is held to on its own, for the tests of this thread.
#[cfg(test)]
pub(super) mod own_bound {
	thread_local! {
		pub(in super::super) static OWN: std::cell::Cell<Option<usize>> =
			const { std::cell::Cell::new(None) };
	}
}
