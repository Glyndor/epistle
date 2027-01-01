//! The lease a server holds on its data directory. It is shared, as that of the
//! commands that run beside a server, and exclusive only while the account
//! folders are moved and linked.

use std::io::ErrorKind;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use crate::directory_store::AccountStore;
use crate::storage::lock::{FileLock, LOCK_WAIT};

/// How long a server start waits for another process that holds the store: the
/// folder pass of the other process ([`LOCK_WAIT`]) and a margin of 5 seconds.
const START_WAIT: Duration = Duration::from_secs(LOCK_WAIT.as_secs() + 5);

pub(crate) struct StoreLease {
	lock: Arc<FileLock>,
}

impl StoreLease {
	/// Take the store shared, beside whoever else holds it. A server start waits
	/// up to [`START_WAIT`] for a holder that has the store exclusively; this is
	/// called by the start of `serve` only.
	pub(crate) fn take(data_dir: &Path) -> std::io::Result<Self> {
		let lock = match FileLock::store_shared(data_dir) {
			Ok(lock) => lock,
			Err(error) if error.kind() == ErrorKind::WouldBlock => {
				crate::cli::style::warn(
					"another process holds the data directory; waiting up to 35 seconds",
				);
				FileLock::store_shared_within(data_dir, START_WAIT)?
			}
			Err(error) => return Err(error),
		};
		Ok(Self {
			lock: Arc::new(lock),
		})
	}

	/// The lease the caller already holds, or one taken now.
	pub(crate) fn or_take(lease: Option<Arc<Self>>, data_dir: &Path) -> std::io::Result<Arc<Self>> {
		match lease {
			Some(lease) => Ok(lease),
			None => Self::take(data_dir).map(Arc::new),
		}
	}

	/// Move the account folders that wait for it, if no other process is
	/// there. With nothing to move the lease is not touched. Whatever comes of
	/// it, from here on no link is followed to the folder of another
	/// identifier than the account holds.
	pub(crate) async fn settle(
		&self,
		data_dir: &Path,
		accounts: &Arc<AccountStore>,
	) -> std::io::Result<()> {
		accounts.hold_links();
		if !super::adopt_folders::pending(data_dir, accounts).await {
			return Ok(());
		}
		match self.lock.own_store() {
			Ok(()) => {
				// The store is held alone, but it may have been rewritten since the
				// accounts were read: they are read again before the folder pass
				// takes its snapshot of the identifiers, as on the other branch.
				let reread = super::adopt_folders::reread(accounts).await;
				if reread.is_ok() {
					super::adopt_folders::layout(data_dir, accounts, Arc::clone(&self.lock)).await;
				}
				self.lock.share_store()?;
				reread
			}
			Err(error) => {
				// flock turns a shared lease into an exclusive one by dropping
				// the shared lock first, so a failed attempt may leave none. In
				// that instant only a maintenance command that needs the store
				// alone can take it, and it may be rewriting the store: the
				// lease is taken back, waiting up to START_WAIT for an exclusive
				// holder to let go, or the start fails with "store is in use", so
				// that no server serves without a lease. The wait runs on a
				// blocking thread, never on a runtime worker.
				let lock = Arc::clone(&self.lock);
				tokio::task::spawn_blocking(move || lock.share_store_within(START_WAIT))
					.await
					.map_err(std::io::Error::other)??;
				if error.kind() == ErrorKind::WouldBlock {
					tracing::warn!(
						"another process holds the data directory; no account folder is moved or linked in this start"
					);
				} else {
					tracing::warn!(
						%error,
						"the data directory cannot be held alone; no account folder is moved or linked in this start"
					);
				}
				// The store may have been rewritten while no lease was held.
				super::adopt_folders::reread(accounts).await
			}
		}
	}
}
