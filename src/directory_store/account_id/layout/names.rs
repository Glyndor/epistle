//! The account names a pass may join to a path: the plain ones.

use std::collections::HashMap;

use super::super::AccountId;
use crate::util::path_component::AccountName;

/// Whether `name` is one plain path component.
pub(super) fn joins(name: &str) -> bool {
	AccountName::new(name).is_ok()
}

/// The accounts of `accounts` whose name can be joined, by name.
pub(super) fn plain(accounts: &[(String, AccountId)]) -> HashMap<&str, AccountId> {
	accounts
		.iter()
		.filter(|(name, _)| joins(name))
		.map(|(name, id)| (name.as_str(), *id))
		.collect()
}

/// Log the accounts that [`plain`] leaves out.
pub(super) fn report(accounts: &[(String, AccountId)]) {
	for (name, _) in accounts.iter().filter(|(name, _)| !joins(name)) {
		tracing::warn!(
			account = %crate::log_id::account(name),
			"the account name is not one plain path component; no folder is moved or linked for it"
		);
	}
}
