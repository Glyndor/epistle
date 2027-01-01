//! What an account stores in a remote blob backend.
//!
//! The quota counts local blobs off the disk. A remote store cannot be walked
//! on each upload, so each account has a ledger in its local blob partition,
//! `blobs/accounts/<account>/remote-usage.json`: the bytes and the number of
//! blobs it holds. A blob is recorded in the ledger before its write starts
//! (an intent), and settled when the write ends. An intent stays counted
//! until it is settled, or a listing that began after its write ended shows
//! that the store does not hold it. The listing of the account's prefix sets
//! the ledger again (see [`refresh`]), keeping every blob charged or settled
//! after the listing began at its greater size. With the local backend no
//! ledger exists.
//!
//! Every change happens under an exclusive lock on a sibling file, so the
//! server and the `verify` command do not lose each other's writes, and the
//! file is replaced atomically, so a reader needs no lock. A ledger that is
//! missing, cut short or written for another account is not known, and is
//! built again from the listing.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::api::jmap::blob_path;
use crate::directory_store::{AccountId, same_owner};
use crate::storage::lock::FileLock;
use crate::storage::{BlobAccount, RemoteBlob};

mod refresh;
mod uploads;

pub(crate) use refresh::{FIRST_LISTING_WAIT, correct, listed_within};

/// The ledger of a partition.
const LEDGER: &str = "remote-usage.json";

/// The file whose lock orders the changes to the ledger.
const LOCK: &str = ".remote-usage.lock";

/// How long a change of the ledger waits for the lock of the account.
#[cfg(not(test))]
const LEDGER_LOCK_WAIT: Duration = Duration::from_secs(10);
/// Under test it must outlast a slow CI runner, where several uploads of one
/// account take the lock in turn; a busy lock is still given up after this.
#[cfg(test)]
const LEDGER_LOCK_WAIT: Duration = Duration::from_secs(2);
/// How long it sleeps between two tries.
const LEDGER_LOCK_POLL: Duration = Duration::from_millis(20);

#[derive(Debug, Default, Serialize, Deserialize)]
struct Ledger {
	account: String,
	id: Option<String>,
	bytes: u64,
	blobs: u64,
	/// Whether a listing has set the ledger at least once. Until then it only
	/// holds what was added, which is not what the account stores.
	listed: bool,
	/// Listings begun, and the newest of them that has set the ledger.
	started: u64,
	applied: u64,
	/// Blobs settled while a listing was under way, which it may not show.
	pending: BTreeMap<Uuid, u64>,
	/// Blobs whose write is recorded and not settled yet, with their bytes.
	/// They stay counted until a listing shows them or shows they are gone.
	#[serde(default)]
	intents: BTreeMap<Uuid, u64>,
}

impl Ledger {
	fn id(&self) -> Option<AccountId> {
		self.id.as_deref()?.parse().ok()
	}
}

/// A listing that has begun: what [`apply`] needs to merge its answer with
/// what was added meanwhile.
pub(crate) struct Listing {
	generation: u64,
	/// The intents whose write had ended when the listing began. A blob of
	/// them that the listing does not show is not in the store.
	ended: BTreeSet<Uuid>,
}

/// The blobs being written now, by the partition they go to.
type InFlight = Mutex<HashMap<PathBuf, HashSet<Uuid>>>;

fn in_flight() -> MutexGuard<'static, HashMap<PathBuf, HashSet<Uuid>>> {
	static IN_FLIGHT: OnceLock<InFlight> = OnceLock::new();
	IN_FLIGHT
		.get_or_init(InFlight::default)
		.lock()
		.unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn partition_key(data_dir: &Path, account: &BlobAccount) -> PathBuf {
	data_dir.join(account.as_str())
}

/// The blobs of `account` whose write is under way in this process.
fn writing(data_dir: &Path, account: &BlobAccount) -> HashSet<Uuid> {
	in_flight()
		.get(&partition_key(data_dir, account))
		.cloned()
		.unwrap_or_default()
}

/// The write of blob `id` into `partition` is over, stored or not.
fn finished(partition: &Path, id: Uuid) {
	let mut writing = in_flight();
	if let Some(ids) = writing.get_mut(partition) {
		ids.remove(&id);
		if ids.is_empty() {
			writing.remove(partition);
		}
	}
}

fn ledger_path(data_dir: &Path, account: &BlobAccount) -> std::io::Result<PathBuf> {
	Ok(blob_path::account_dir(data_dir, account)?.join(LEDGER))
}

/// The ledger of `account`, when there is a whole one that is its own.
fn read(data_dir: &Path, account: &BlobAccount) -> Option<Ledger> {
	let bytes = std::fs::read(ledger_path(data_dir, account).ok()?).ok()?;
	let ledger: Ledger = serde_json::from_slice(&bytes).ok()?;
	(ledger.account == account.as_str() && same_owner(ledger.id(), account.id())).then_some(ledger)
}

/// The lock of the ledger of `account`, waited for at most
/// [`LEDGER_LOCK_WAIT`]. A lock that is not free in that time is an
/// error, not a wait without an end.
fn ledger_lock(path: &Path) -> std::io::Result<FileLock> {
	let deadline = Instant::now() + LEDGER_LOCK_WAIT;
	loop {
		if let Some(lock) = FileLock::try_acquire(path)? {
			return Ok(lock);
		}
		if Instant::now() >= deadline {
			return Err(std::io::Error::new(
				std::io::ErrorKind::TimedOut,
				"the usage ledger of the account is busy",
			));
		}
		std::thread::sleep(LEDGER_LOCK_POLL);
	}
}

/// Change the ledger of `account` under its lock, starting from an empty one
/// when there is none to trust. A change that fails writes nothing.
fn update<T>(
	data_dir: &Path,
	account: &BlobAccount,
	change: impl FnOnce(&mut Ledger) -> std::io::Result<T>,
) -> std::io::Result<T> {
	let dir = blob_path::account_dir(data_dir, account)?;
	crate::storage::create_private_dir(&blob_path::private_root(data_dir)?, &dir)?;
	let _lock = ledger_lock(&dir.join(LOCK))?;
	let mut ledger = read(data_dir, account).unwrap_or_else(|| Ledger {
		account: account.as_str().to_string(),
		id: account.id().map(|id| id.to_string()),
		..Ledger::default()
	});
	let out = change(&mut ledger)?;
	crate::storage::write_secret(&dir.join(LEDGER), &serde_json::to_vec(&ledger)?)?;
	Ok(out)
}

/// The intents of `ledger` whose write is under way, in this process or in
/// another one. Called under the ledger lock, so no intent is added meanwhile.
fn busy_intents(
	data_dir: &Path,
	account: &BlobAccount,
	ledger: &Ledger,
) -> std::io::Result<HashSet<Uuid>> {
	let dir = blob_path::account_dir(data_dir, account)?;
	let mut busy = writing(data_dir, account);
	for id in ledger.intents.keys() {
		if !busy.contains(id) && uploads::held_elsewhere(&dir, *id)? {
			busy.insert(*id);
		}
	}
	Ok(busy)
}

/// The bytes the ledger of `account` holds, `0` without one.
pub(crate) fn known_bytes(data_dir: &Path, account: &BlobAccount) -> u64 {
	read(data_dir, account).map_or(0, |ledger| ledger.bytes)
}

/// Whether a listing has set the ledger of `account`.
pub(crate) fn is_listed(data_dir: &Path, account: &BlobAccount) -> bool {
	read(data_dir, account).is_some_and(|ledger| ledger.listed)
}

/// Add a blob of `bytes` to the ledger of `account`, unless its intent is
/// already recorded: the intent counted it. A blob added while a listing runs
/// is kept for that listing.
pub(crate) fn record(
	data_dir: &Path,
	account: &BlobAccount,
	id: Uuid,
	bytes: u64,
) -> std::io::Result<()> {
	update(data_dir, account, |ledger| {
		if ledger.intents.remove(&id).is_none() {
			ledger.bytes = ledger.bytes.saturating_add(bytes);
			ledger.blobs = ledger.blobs.saturating_add(1);
		}
		if ledger.started > ledger.applied {
			ledger.pending.insert(id, bytes);
		}
		Ok(())
	})
}

/// Record the intent of blob `id` of `bytes` before its write starts.
fn intend_blob(
	data_dir: &Path,
	account: &BlobAccount,
	id: Uuid,
	bytes: u64,
) -> std::io::Result<()> {
	update(data_dir, account, |ledger| {
		if ledger.intents.insert(id, bytes).is_none() {
			ledger.bytes = ledger.bytes.saturating_add(bytes);
			ledger.blobs = ledger.blobs.saturating_add(1);
		}
		Ok(())
	})
}

/// Take the intent of blob `id` back: its write did not store it.
fn unintend_blob(data_dir: &Path, account: &BlobAccount, id: Uuid) -> std::io::Result<()> {
	update(data_dir, account, |ledger| {
		if let Some(bytes) = ledger.intents.remove(&id) {
			ledger.bytes = ledger.bytes.saturating_sub(bytes);
			ledger.blobs = ledger.blobs.saturating_sub(1);
		}
		Ok(())
	})
}

/// Note that a listing of `account` is about to begin.
pub(crate) fn begin(data_dir: &Path, account: &BlobAccount) -> std::io::Result<Listing> {
	update(data_dir, account, |ledger| {
		ledger.started = ledger.started.saturating_add(1);
		if let Ok(dir) = blob_path::account_dir(data_dir, account) {
			uploads::sweep(&dir);
		}
		let busy = busy_intents(data_dir, account, ledger)?;
		Ok(Listing {
			generation: ledger.started,
			ended: ledger
				.intents
				.keys()
				.filter(|id| !busy.contains(id))
				.copied()
				.collect(),
		})
	})
}

/// Keep the larger size of blob `id` in `counted`.
fn raise(counted: &mut BTreeMap<Uuid, u64>, id: Uuid, bytes: u64) {
	let size = counted.entry(id).or_insert(0);
	*size = (*size).max(bytes);
}

/// Set the ledger of `account` from the answer of `listing`. Every blob is
/// counted once, at the greater of the size the listing shows and the size it
/// was charged or settled with after the listing began. A blob whose write is
/// still under way is counted by its intent, not by the listing. An answer
/// older than the one the ledger holds changes nothing.
pub(crate) fn apply(
	data_dir: &Path,
	account: &BlobAccount,
	listing: &Listing,
	blobs: &[RemoteBlob],
) -> std::io::Result<()> {
	update(data_dir, account, |ledger| {
		if listing.generation <= ledger.applied {
			return Ok(());
		}
		let busy = busy_intents(data_dir, account, ledger)?;
		let shown: BTreeSet<Uuid> = blobs.iter().map(|blob| blob.id).collect();
		let mut counted = BTreeMap::new();
		for blob in blobs.iter().filter(|blob| !busy.contains(&blob.id)) {
			raise(&mut counted, blob.id, blob.bytes);
		}
		for (id, bytes) in std::mem::take(&mut ledger.intents) {
			if busy.contains(&id) {
				raise(&mut counted, id, bytes);
				ledger.intents.insert(id, bytes);
			} else if shown.contains(&id) {
				// The store holds it, and the listing above counts it.
			} else if listing.ended.contains(&id) {
				// Its write ended before the listing began and the store
				// does not hold it: it is not counted.
			} else {
				raise(&mut counted, id, bytes);
				ledger.intents.insert(id, bytes);
			}
		}
		for (id, bytes) in &ledger.pending {
			raise(&mut counted, *id, *bytes);
		}
		ledger.bytes = counted.values().copied().fold(0, u64::saturating_add);
		ledger.blobs = counted.len() as u64;
		ledger.listed = true;
		ledger.applied = listing.generation;
		if ledger.started <= ledger.applied {
			ledger.started = ledger.applied;
			ledger.pending.clear();
		}
		Ok(())
	})
}

/// A blob being written to a remote store. Its intent is recorded before the
/// write, so that a write whose outcome is not known stays counted. Settling
/// it keeps the blob counted and discarding it takes the intent back.
pub(crate) struct Charge {
	data_dir: PathBuf,
	account: BlobAccount,
	id: Uuid,
	bytes: u64,
	/// Whether the account has a storage limit. Without one the blob is only
	/// recorded in a ledger that already exists.
	limited: bool,
	/// Whether an intent was recorded for the blob.
	intended: bool,
	/// The sibling lock of the write, held while the intent stands.
	lock: Option<FileLock>,
}

impl Charge {
	pub(crate) fn new(
		data_dir: &Path,
		account: &BlobAccount,
		id: Uuid,
		bytes: u64,
		limited: bool,
	) -> Self {
		in_flight()
			.entry(partition_key(data_dir, account))
			.or_default()
			.insert(id);
		Self {
			data_dir: data_dir.to_path_buf(),
			account: account.clone(),
			id,
			bytes,
			limited,
			intended: false,
			lock: None,
		}
	}

	/// Record the intent before the write starts, holding the sibling lock of
	/// the write from then on. An error means nothing was recorded, and the
	/// write must not start.
	pub(crate) async fn intend(mut self) -> std::io::Result<Self> {
		tokio::task::spawn_blocking(move || {
			let wanted = self.limited
				|| ledger_path(&self.data_dir, &self.account).is_ok_and(|path| path.exists());
			if wanted {
				let dir = blob_path::account_dir(&self.data_dir, &self.account)?;
				crate::storage::create_private_dir(
					&blob_path::private_root(&self.data_dir)?,
					&dir,
				)?;
				let lock = FileLock::acquire_within(
					&uploads::path(&dir, self.id),
					crate::storage::lock::BOUNDED_WAIT,
				)?;
				intend_blob(&self.data_dir, &self.account, self.id, self.bytes)?;
				self.lock = Some(lock);
				self.intended = true;
			}
			Ok(self)
		})
		.await
		.map_err(std::io::Error::other)?
	}

	/// Unlink the upload lock while this charge holds it, then let it go.
	fn end_upload(&mut self) {
		let Some(lock) = self.lock.take() else {
			return;
		};
		match blob_path::account_dir(&self.data_dir, &self.account) {
			Ok(dir) => uploads::unlink(lock, &dir, self.id),
			Err(_) => drop(lock),
		}
	}

	/// The blob was stored and its write ended. An error leaves the intent in
	/// the ledger, so the blob stays counted until a listing settles it.
	pub(crate) async fn settle(mut self) -> std::io::Result<()> {
		tokio::task::spawn_blocking(move || {
			let changed = if self.intended {
				record(&self.data_dir, &self.account, self.id, self.bytes)
			} else {
				Ok(())
			};
			self.end_upload();
			changed
		})
		.await
		.map_err(std::io::Error::other)?
	}

	/// The blob was not stored. An error leaves the intent in the ledger, so
	/// the blob stays counted until a listing settles it.
	pub(crate) async fn discard(mut self) -> std::io::Result<()> {
		tokio::task::spawn_blocking(move || {
			let changed = if self.intended {
				unintend_blob(&self.data_dir, &self.account, self.id)
			} else {
				Ok(())
			};
			self.end_upload();
			changed
		})
		.await
		.map_err(std::io::Error::other)?
	}
}

impl Drop for Charge {
	fn drop(&mut self) {
		finished(&partition_key(&self.data_dir, &self.account), self.id);
	}
}

/// Remove the ledger of `account`, when it has one: the account is gone.
pub(crate) fn forget(data_dir: &Path, account: &BlobAccount) {
	let Ok(dir) = blob_path::account_dir(data_dir, account) else {
		return;
	};
	let path = dir.join(LEDGER);
	if !path.exists() {
		return;
	}
	let removed = FileLock::acquire(&dir.join(LOCK)).and_then(|_lock| std::fs::remove_file(&path));
	if let Err(error) = removed {
		tracing::warn!(
			account = %crate::log_id::account(account.as_str()),
			%error,
			"cannot remove the usage ledger"
		);
	}
}

/// The accounts that have a ledger file, whole or not, each with the
/// identifier its ledger records.
pub(crate) fn accounts_with_ledger(data_dir: &Path) -> Vec<BlobAccount> {
	let partitions = blob_path::blob_root(data_dir).join("accounts");
	let Ok(entries) = crate::util::fs_walk::rooted::read_dir(data_dir, partitions) else {
		return Vec::new();
	};
	entries
		.flatten()
		.filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
		.filter_map(|entry| {
			let name = entry.file_name().into_string().ok()?;
			let bytes = std::fs::read(entry.path().join(LEDGER)).ok()?;
			let id = serde_json::from_slice::<Ledger>(&bytes)
				.ok()
				.and_then(|ledger| ledger.id());
			BlobAccount::new_with_id(&name, id)
		})
		.collect()
}

/// Remove every ledger: the server keeps its blobs on the local disk.
pub(crate) fn discard_all(data_dir: &Path) {
	for account in accounts_with_ledger(data_dir) {
		forget(data_dir, &account);
	}
}

#[cfg(test)]
mod tests;
