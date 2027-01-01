//! Setting a ledger from the listing of the store, and waiting for the first
//! one.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::{apply, begin, is_listed};
use crate::storage::{BlobAccount, BlobBackend, BlobError};
use crate::util::blocking::may_block;

/// How long an upload waits for the first listing of its account.
pub(crate) const FIRST_LISTING_WAIT: Duration = Duration::from_secs(5);

/// How long after a first listing failed the requests that wait for one are
/// answered without starting another: a walk of a large partition is costly.
const RETRY_AFTER: Duration = Duration::from_secs(300);

/// The turn to list one account. It holds when its last first listing failed.
type Turn = Arc<tokio::sync::Mutex<Option<Instant>>>;

/// One turn per account of a data directory, so that uploads that arrive
/// together share one first listing.
type Turns = Mutex<HashMap<PathBuf, Turn>>;

fn turns() -> MutexGuard<'static, HashMap<PathBuf, Turn>> {
	static TURNS: OnceLock<Turns> = OnceLock::new();
	TURNS
		.get_or_init(Turns::default)
		.lock()
		.unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn turn_of(data_dir: &Path, account: &BlobAccount) -> Turn {
	Arc::clone(turns().entry(data_dir.join(account.as_str())).or_default())
}

/// Drop the turn of `account` from the map when nobody else holds it and it
/// records no failure: a failure keeps its back-off, and the next caller
/// makes a turn again when there is none.
fn forget_turn(data_dir: &Path, account: &BlobAccount) {
	let key = data_dir.join(account.as_str());
	let mut map = turns();
	let idle = map.get(&key).is_some_and(|turn| {
		Arc::strong_count(turn) == 1 && turn.try_lock().is_ok_and(|failed| failed.is_none())
	});
	if idle {
		map.remove(&key);
	}
}

/// Whether the process-wide map holds a turn for `account`.
#[cfg(test)]
pub(super) fn has_turn(data_dir: &Path, account: &BlobAccount) -> bool {
	turns().contains_key(&data_dir.join(account.as_str()))
}

/// List what `account` holds in `backend` and set its ledger from it. With
/// `expire`, the blobs last written longer ago than that are deleted first and
/// not counted; the number of those deleted is returned. A blob that cannot be
/// deleted stays counted. A listing that fails leaves what the ledger holds.
pub(crate) async fn correct(
	backend: &dyn BlobBackend,
	data_dir: &Path,
	account: &BlobAccount,
	expire: Option<Duration>,
) -> Result<usize, BlobError> {
	let listing = may_block(|| begin(data_dir, account))?;
	let mut blobs = backend.account_blobs(account).await?;
	let mut removed = 0;
	if let Some(ttl) = expire {
		let now = SystemTime::now()
			.duration_since(UNIX_EPOCH)
			.unwrap_or_default()
			.as_secs();
		let mut kept = Vec::with_capacity(blobs.len());
		for blob in blobs {
			let expired = blob
				.modified
				.is_some_and(|modified| now.saturating_sub(modified) > ttl.as_secs());
			if expired && delete(backend, account, blob.id).await.is_ok() {
				removed += 1;
			} else {
				kept.push(blob);
			}
		}
		blobs = kept;
	}
	may_block(|| apply(data_dir, account, &listing, &blobs))?;
	Ok(removed)
}

/// Delete a blob and its sidecars, the payload first.
async fn delete(
	backend: &dyn BlobBackend,
	account: &BlobAccount,
	id: uuid::Uuid,
) -> Result<(), BlobError> {
	for suffix in crate::api::jmap::blob_path::SUFFIXES {
		backend.delete(account, id, suffix).await?;
	}
	Ok(())
}

/// [`is_listed`] away from the async workers, since it reads the disk.
async fn is_listed_off_path(data_dir: &Path, account: &BlobAccount) -> bool {
	let (data_dir, account) = (data_dir.to_path_buf(), account.clone());
	tokio::task::spawn_blocking(move || is_listed(&data_dir, &account))
		.await
		.unwrap_or(false)
}

/// Whether the ledger of `account` has been set by a listing, starting one
/// when it has not, none is under way and none failed within [`RETRY_AFTER`],
/// and waiting at most `wait` for it. The listing goes on after the wait ends.
pub(crate) async fn listed_within(
	backend: Arc<dyn BlobBackend>,
	data_dir: &Path,
	account: BlobAccount,
	wait: Duration,
) -> bool {
	if is_listed_off_path(data_dir, &account).await {
		return true;
	}
	let turn = turn_of(data_dir, &account);
	if let Ok(mut failed) = Arc::clone(&turn).try_lock_owned()
		&& failed.is_none_or(|at| at.elapsed() >= RETRY_AFTER)
	{
		let (data_dir, account) = (data_dir.to_path_buf(), account.clone());
		tokio::spawn(async move {
			if !is_listed_off_path(&data_dir, &account).await {
				let listed = correct(backend.as_ref(), &data_dir, &account, None).await;
				*failed = match listed {
					Ok(_) => None,
					// The lock was busy: the next caller tries again at once.
					Err(BlobError::Io(error)) if error.kind() == std::io::ErrorKind::TimedOut => {
						None
					}
					Err(error) => {
						tracing::warn!(
							account = %crate::log_id::account(account.as_str()),
							%error,
							"cannot list the blobs of the account"
						);
						Some(Instant::now())
					}
				};
			}
			drop(failed);
			forget_turn(&data_dir, &account);
		});
	}
	let _ = tokio::time::timeout(wait, turn.lock()).await;
	let listed = is_listed_off_path(data_dir, &account).await;
	drop(turn);
	forget_turn(data_dir, &account);
	listed
}
