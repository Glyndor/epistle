//! The move of each account folder under the identifier of its account.

use std::path::Path;
use std::sync::Arc;

use crate::directory_store::{AccountStore, account_layout};
use crate::storage::lock::FileLock;
use crate::util::path_component::BY_ID;

/// Whether [`layout`] has anything to do. A look that fails counts as yes, and
/// the pass reports why. Never while an account is called `by-id`, the
/// directory the folders move into: one that has no identifier yet is not in
/// the list the pass is given.
pub(super) async fn pending(data_dir: &Path, store: &Arc<AccountStore>) -> bool {
	if store.holds_account(BY_ID) {
		tracing::warn!(
			"an account is called by-id, the directory the account folders move into; the folders stay under the account names"
		);
		return false;
	}
	let store = Arc::clone(store);
	let data_dir = data_dir.to_path_buf();
	tokio::task::spawn_blocking(move || {
		account_layout::pending(&data_dir, &store.accounts_with_ids())
	})
	.await
	.map_or(true, |looked| looked.unwrap_or(true))
}

/// The identifiers of the accounts read again once the lease is held, before
/// the folder pass takes its snapshot: the static registry and `accounts.toml`
/// (see [`AccountStore::reread_ids`]). The SQL and LDAP identifiers are not read
/// again here. The reading waits for the lock of `accounts.toml`, so it runs on
/// a blocking thread.
pub(super) async fn reread(store: &Arc<AccountStore>) -> std::io::Result<()> {
	let store = Arc::clone(store);
	tokio::task::spawn_blocking(move || store.reread_ids().map_err(std::io::Error::other))
		.await
		.map_err(std::io::Error::other)?
}

/// The folder of each account moved under its identifier, before anything
/// serves or writes into one. An account whose folder cannot be moved keeps it
/// under its name, which every path still resolves.
pub(super) async fn layout(data_dir: &Path, store: &Arc<AccountStore>, lease: Arc<FileLock>) {
	let store = Arc::clone(store);
	let data_dir = data_dir.to_path_buf();
	let begun = std::time::Instant::now();
	let moved = tokio::task::spawn_blocking(move || {
		// The lease ends with the move, not with the future that began it: a blocking task is not cancelled.
		let _lease = lease;
		account_layout::adopt(&data_dir, &store.accounts_with_ids())
	})
	.await;
	tracing::info!(
		milliseconds = begun.elapsed().as_millis(),
		"the account folder pass ended"
	);
	match moved {
		Ok(Ok(0)) => {}
		Ok(Ok(moved)) => tracing::info!(moved, "account folders moved under their identifier"),
		Ok(Err(error)) => tracing::error!(
			error = %error.kind(),
			"the account folders could not be moved under their identifier"
		),
		Err(_) => {
			tracing::error!("the pass that moves the account folders under their identifier failed")
		}
	}
}

#[cfg(test)]
#[path = "adopt_folders_tests.rs"]
mod tests;
