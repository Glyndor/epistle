//! What an account may be called, and what happens to a directory row that
//! breaks the rule.
//!
//! The name doubles as a directory under `<data_dir>/accounts/`, so this is
//! the boundary between a directory backend and the filesystem. External
//! directories only have to name accounts with a safe path component; the
//! stricter creation policy applies to accounts made here.

use super::StoreError;
use crate::util::path_component::{AccountName, DigestName};

/// Drop the accounts an external directory named unsafely, logging each one.
///
/// An account name doubles as a directory name under `<data_dir>/accounts/`,
/// and `mailbox_dir` joins it without checking: it validates the *mailbox*
/// name and trusts the account. Config accounts are checked by
/// `Config::validate_accounts` and API/SCIM accounts by `add`, but SQL and
/// LDAP rows went straight into the store, so a directory that returned
/// `../..` reached the filesystem through the authenticated session.
///
/// Rejected rows are dropped rather than failing the whole refresh: these
/// sources are reloaded on a timer, and one malformed row must not take the
/// entire directory offline. It must not reach a path either.
pub(super) fn with_safe_names<T>(
	accounts: Vec<T>,
	source: &str,
	name_of: impl Fn(&T) -> &str,
) -> Vec<T> {
	accounts
		.into_iter()
		.filter(|account| {
			let name = name_of(account);
			if AccountName::new(name).is_ok() {
				true
			} else {
				tracing::warn!(
					source,
					account = %DigestName::pseudonym(name),
					"ignoring a directory account whose name cannot be a directory name",
				);
				false
			}
		})
		.collect()
}

/// Warn about rows of one external source whose names differ only in case.
/// Only rows of the same source are compared: a pair split between SQL and
/// LDAP is not reported.
///
/// The loader keeps every name exactly as the source gave it: the name is the
/// directory under `<data_dir>/accounts/`, so lowercasing it would point an
/// existing install at an empty mailbox after an upgrade. The login lookup
/// ignores case, so the two spellings of a pair are the same login; the
/// warning tells the operator to fix the source. No row is dropped.
///
/// `migrations/0004_directory.sql` says the SQL loader lowercases `name`.
/// That is not what the code does, and the file cannot be edited because
/// sqlx checks its checksum, so the discrepancy is documented here.
pub(super) fn warn_case_duplicates<T>(
	accounts: Vec<T>,
	source: &str,
	name_of: impl Fn(&T) -> &str,
) -> Vec<T> {
	let mut first_seen: std::collections::HashMap<String, String> =
		std::collections::HashMap::new();
	for account in &accounts {
		let name = name_of(account);
		match first_seen.entry(name.to_ascii_lowercase()) {
			std::collections::hash_map::Entry::Occupied(entry) if entry.get() != name => {
				tracing::warn!(
					source,
					first = %crate::log_id::account(entry.get()),
					second = %crate::log_id::account(name),
					"two directory accounts differ only in case; both are kept",
				);
			}
			std::collections::hash_map::Entry::Occupied(_) => {}
			std::collections::hash_map::Entry::Vacant(entry) => {
				entry.insert(name.to_string());
			}
		}
	}
	accounts
}

pub(crate) fn validate_name(name: &str) -> Result<(), StoreError> {
	crate::util::account_rule::check(name)
		.map_err(|fault| StoreError::Invalid(crate::util::account_rule::refusal(name, &fault)))
}

/// [`validate_name`] for an account about to be created, which also refuses
/// a name shaped like a UUID. Accounts that already have one are not refused
/// by [`validate_name`].
pub(crate) fn validate_new_name(name: &str) -> Result<(), StoreError> {
	crate::util::account_rule::check_new(name)
		.map_err(|fault| StoreError::Invalid(crate::util::account_rule::refusal(name, &fault)))
}
