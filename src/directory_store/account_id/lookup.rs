//! Finding the account behind a log pseudonym: the reverse of
//! [`crate::log_id::of`], which the one-way HMAC does not allow without
//! trying every identifier the registry knows.

use super::AccountId;
use super::registry::{self, Registry, Source};
use crate::directory_store::{AccountStore, StoreError};

/// An account whose identifier has a given log pseudonym.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdMatch {
	/// The name the account had when the registry recorded it.
	pub name: String,
	/// Whether that account still exists. `false` for a retired identifier
	/// (its account was removed, or replaced by one of the same name).
	pub exists: bool,
}

impl AccountStore {
	/// The accounts, live or retired, whose identifier satisfies `matches`,
	/// in the order the registry lists them: live ones first. An unreadable
	/// registry is an error, not an empty answer.
	pub fn accounts_with_id(
		&self,
		matches: impl Fn(&AccountId) -> bool,
	) -> Result<Vec<IdMatch>, StoreError> {
		let registry = Registry::load(&registry::path(self.data_dir()))?;
		// A registry of the external directories that cannot be read has no
		// account to find; the rest is still searched.
		let external = Registry::load(&registry::external_path(self.data_dir()))
			.inspect_err(|error| {
				tracing::warn!(%error, "the accounts of the external directories cannot be searched");
			})
			.unwrap_or_default();
		// The accounts as the file holds them, not the mirror this store
		// loaded earlier: an account another process made since is not dead.
		let accounts = self.accounts_on_disk()?;
		let mut found = Vec::new();
		for registry in [&registry, &external] {
			let live = registry
				.accounts
				.iter()
				.filter(|entry| matches(&entry.id))
				.map(|entry| IdMatch {
					name: entry.name.clone(),
					exists: !registry.is_tombstoned(entry.id)
						&& match entry.source {
							Source::Static => self.is_static(&entry.name),
							Source::Dynamic => accounts.iter().any(|account| {
								account.name == entry.name && account.id == Some(entry.id)
							}),
							// An entry that is not retired was listed by the last
							// load of its directory.
							Source::Sql | Source::Ldap => true,
						},
				});
			found.extend(live);
		}
		for registry in [&registry, &external] {
			found.extend(
				registry
					.tombstones
					.iter()
					.filter(|stone| matches(&stone.id))
					.map(|stone| IdMatch {
						name: stone.name.clone(),
						exists: false,
					}),
			);
		}
		Ok(found)
	}
}
