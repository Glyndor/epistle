//! What an app-password command checks before it changes anything.

use std::process::ExitCode;

use crate::cli::masked::first_address;
use crate::config::Config;
use crate::directory_store::{AccountStore, AppPasswordStore};

/// Open the account store and refuse anything that is not a real
/// dynamic account (exit code 2; a store that cannot be opened is 1). `AppPasswordStore::add` does not enforce this, so
/// a typo (or a hostile `epistle app-password-create` against a fresh
/// `data_dir`) would otherwise produce an orphan credential that a
/// later account with the same name inherits. Static accounts are
/// not dynamic, so we reject them too: `AppPasswordStore` would not
/// be able to attribute the credential to them anyway. Answers the identifier
/// the account holds, if it has one yet, for the credential to record.
pub(super) fn ensure_known_dynamic_account(
	config: &Config,
	account: &str,
) -> Result<Option<crate::directory_store::AccountId>, ExitCode> {
	let _ = crate::cli::trail::open(config);
	let store = AccountStore::open(
		&config.data_dir,
		config.domains.clone(),
		config.domain_aliases.clone(),
		config.accounts.clone(),
	)
	.map_err(|error| {
		crate::cli::style::error(format_args!("opening account store: {error}"));
		ExitCode::FAILURE
	})?;
	if store.is_static(account) {
		return Err(crate::cli::exit::policy(format_args!(
			"account {account} is a static account; edit mail.toml to manage its credentials"
		)));
	}
	let Some(_) = first_address(&store, account) else {
		return Err(crate::cli::exit::refused(format_args!(
			"no such account: {account}"
		)));
	};
	Ok(store.account_id(account))
}

/// Open the store and check that `account` has an app password `label`
/// (exit code 2 when it has not).
pub(super) fn open_known(
	config: &Config,
	account: &str,
	label: &str,
) -> Result<AppPasswordStore, ExitCode> {
	let _ = crate::cli::trail::open(config);
	let store = AppPasswordStore::open(&config.data_dir).map_err(|error| {
		crate::cli::style::error(format_args!("opening app-password store: {error}"));
		ExitCode::FAILURE
	})?;
	let known = store
		.list()
		.iter()
		.any(|(owner, name, _, _, _)| owner.eq_ignore_ascii_case(account) && name == label);
	if known {
		return Ok(store);
	}
	Err(crate::cli::exit::refused(format!(
		"{} has no app password \"{}\"",
		account.to_ascii_lowercase(),
		crate::cli::term::sanitize(label)
	)))
}
