//! The lease a server holds on its data directory. It is shared, as that of the
//! commands that run beside a server, and exclusive only while the account
//! folders are moved and linked.

use std::io::ErrorKind;
use std::path::Path;
use std::sync::Arc;

use crate::directory_store::AccountStore;
use crate::storage::lock::FileLock;

pub(crate) struct StoreLease {
	lock: FileLock,
}

impl StoreLease {
	/// Take the store shared, beside whoever else holds it.
	pub(crate) fn take(data_dir: &Path) -> std::io::Result<Self> {
		Ok(Self {
			lock: FileLock::store_shared(data_dir)?,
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
				super::adopt_folders::layout(data_dir, accounts).await;
				self.lock.share_store()
			}
			Err(error) => {
				// flock turns a shared lease into an exclusive one by dropping
				// the shared lock first, so a failed attempt may leave none. In
				// that instant only a maintenance command that needs the store
				// alone can take it, and it may be rewriting the store: the
				// lease is taken back at once, or the start fails with "store is
				// in use", so that no server serves without a lease.
				self.lock.share_store()?;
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
				accounts.reread_ids().map_err(std::io::Error::other)
			}
		}
	}
}
