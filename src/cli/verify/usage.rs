//! The part of `verify` that corrects the usage ledgers of a remote blob
//! backend against the listing of the store.

use crate::config::Config;
use crate::storage::blob_usage;

/// Set every usage ledger of the data directory from the listing of the
/// configured store. Only accounts that have a ledger are listed, so an
/// installation that keeps none reaches no network. Nothing is deleted from
/// the store.
pub(in crate::cli) fn correct(config: &Config) -> Result<(), String> {
	let accounts = blob_usage::accounts_with_ledger(&config.data_dir);
	if accounts.is_empty() {
		return Ok(());
	}
	let backend = crate::storage::build_blob_backend(
		&config.data_dir,
		config.storage.as_ref().and_then(|s| s.blobs.as_ref()),
	)
	.map_err(|error| format!("cannot open the blob store: {error}"))?;
	if !backend.keeps_remotely() {
		return Ok(());
	}
	let runtime = tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.map_err(|error| format!("cannot start the runtime: {error}"))?;
	let mut failures = Vec::new();
	for account in accounts {
		let listed = runtime.block_on(blob_usage::correct(
			backend.as_ref(),
			&config.data_dir,
			&account,
			None,
		));
		if let Err(error) = listed {
			failures.push(format!("{}: {error}", account.as_str()));
		}
	}
	if failures.is_empty() {
		Ok(())
	} else {
		Err(format!(
			"the usage of these accounts could not be listed: {}",
			failures.join(", ")
		))
	}
}
