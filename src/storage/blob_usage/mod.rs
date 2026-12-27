//! What an account stores in a remote blob backend.
//!
//! The quota counts local blobs off the disk. A remote store cannot be walked
//! on each upload, so each account has a ledger in its local blob partition,
//! `blobs/accounts/<account>/remote-usage.json`: the bytes and the number of
//! blobs it holds. A stored blob is added to it, and the listing of the
//! account's prefix sets it again (see [`refresh`]). A blob still being
//! written is left out of what a listing sets, since it is added when its
//! write ends. With the local backend no ledger exists.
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

pub(crate) use refresh::{FIRST_LISTING_WAIT, correct, listed_within};

/// The ledger of a partition.
const LEDGER: &str = "remote-usage.json";

/// The file whose lock orders the changes to the ledger.
const LOCK: &str = ".remote-usage.lock";

/// How long a change of the ledger waits for the lock of the account.
#[cfg(not(test))]
const LEDGER_LOCK_WAIT: Duration = Duration::from_secs(10);
/// Short under test, so that a busy lock is given up in milliseconds.
#[cfg(test)]
const LEDGER_LOCK_WAIT: Duration = Duration::from_millis(50);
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
	/// Blobs added while a listing was under way, which it may not show.
	pending: BTreeMap<Uuid, u64>,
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
	seen: BTreeSet<Uuid>,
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
/// when there is none to trust.
fn update<T>(
	data_dir: &Path,
	account: &BlobAccount,
	change: impl FnOnce(&mut Ledger) -> T,
) -> std::io::Result<T> {
	let dir = blob_path::account_dir(data_dir, account)?;
	crate::storage::create_private_dir(&blob_path::private_root(data_dir)?, &dir)?;
	let _lock = ledger_lock(&dir.join(LOCK))?;
	let mut ledger = read(data_dir, account).unwrap_or_else(|| Ledger {
		account: account.as_str().to_string(),
		id: account.id().map(|id| id.to_string()),
		..Ledger::default()
	});
	let out = change(&mut ledger);
	crate::storage::write_secret(&dir.join(LEDGER), &serde_json::to_vec(&ledger)?)?;
	Ok(out)
}

/// The bytes the ledger of `account` holds, `0` without one.
pub(crate) fn known_bytes(data_dir: &Path, account: &BlobAccount) -> u64 {
	read(data_dir, account).map_or(0, |ledger| ledger.bytes)
}

/// Whether a listing has set the ledger of `account`.
pub(crate) fn is_listed(data_dir: &Path, account: &BlobAccount) -> bool {
	read(data_dir, account).is_some_and(|ledger| ledger.listed)
}

/// Add a blob of `bytes` to the ledger of `account`. Its write, when one was
/// under way, ends under the same lock, so that a listing counts the blob
/// once.
pub(crate) fn record(
	data_dir: &Path,
	account: &BlobAccount,
	id: Uuid,
	bytes: u64,
) -> std::io::Result<()> {
	update(data_dir, account, |ledger| {
		ledger.bytes = ledger.bytes.saturating_add(bytes);
		ledger.blobs = ledger.blobs.saturating_add(1);
		if ledger.started > ledger.applied {
			ledger.pending.insert(id, bytes);
		}
		finished(&partition_key(data_dir, account), id);
	})
}

/// Note that a listing of `account` is about to begin.
pub(crate) fn begin(data_dir: &Path, account: &BlobAccount) -> std::io::Result<Listing> {
	update(data_dir, account, |ledger| {
		ledger.started = ledger.started.saturating_add(1);
		Listing {
			generation: ledger.started,
			seen: ledger.pending.keys().copied().collect(),
		}
	})
}

/// Set the ledger of `account` from the answer of `listing`. A blob added
/// after the listing began and not shown by it stays counted. A blob still
/// being written is not taken from the listing: [`record`] adds it. An answer
/// older than the one the ledger holds changes nothing.
pub(crate) fn apply(
	data_dir: &Path,
	account: &BlobAccount,
	listing: &Listing,
	blobs: &[RemoteBlob],
) -> std::io::Result<()> {
	update(data_dir, account, |ledger| {
		if listing.generation <= ledger.applied {
			return;
		}
		let writing = in_flight()
			.get(&partition_key(data_dir, account))
			.cloned()
			.unwrap_or_default();
		let shown: HashSet<Uuid> = blobs.iter().map(|blob| blob.id).collect();
		ledger
			.pending
			.retain(|id, _| !listing.seen.contains(id) && !shown.contains(id));
		let stored = blobs.iter().filter(|blob| !writing.contains(&blob.id));
		ledger.bytes = stored
			.clone()
			.map(|blob| blob.bytes)
			.chain(ledger.pending.values().copied())
			.fold(0, u64::saturating_add);
		ledger.blobs = (stored.count() + ledger.pending.len()) as u64;
		ledger.listed = true;
		ledger.applied = listing.generation;
		if ledger.started <= ledger.applied {
			ledger.started = ledger.applied;
			ledger.pending.clear();
		}
	})
}

/// A blob being written to a remote store. While it lives, a listing leaves
/// the blob out. Dropping it adds the blob to the ledger, so that a write
/// whose outcome is not known stays counted; [`Charge::discard`] is for a
/// blob that is not in the store.
pub(crate) struct Charge {
	data_dir: PathBuf,
	account: BlobAccount,
	id: Uuid,
	bytes: u64,
	/// Whether the account has a storage limit. Without one the blob is only
	/// added to a ledger that already exists.
	limited: bool,
	kept: bool,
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
			kept: true,
		}
	}

	/// The blob was not stored: nothing is added.
	pub(crate) fn discard(mut self) {
		self.kept = false;
	}

	/// Drop the charge away from the async workers: adding to the ledger
	/// takes a file lock and writes to disk.
	pub(crate) async fn settle(self) {
		if let Err(error) = tokio::task::spawn_blocking(move || drop(self)).await {
			tracing::warn!(%error, "cannot add a blob to the usage ledger");
		}
	}
}

impl Drop for Charge {
	fn drop(&mut self) {
		let wanted = self.kept
			&& (self.limited
				|| ledger_path(&self.data_dir, &self.account).is_ok_and(|path| path.exists()));
		if wanted && let Err(error) = record(&self.data_dir, &self.account, self.id, self.bytes) {
			tracing::warn!(
				account = %crate::log_id::account(self.account.as_str()),
				%error,
				"cannot add a blob to the usage ledger; the next listing counts it"
			);
		}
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
