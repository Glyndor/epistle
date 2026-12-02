//! Accounts whose name has the shape of a UUID. A new account cannot be given
//! such a name, since it is kept for identifiers, but the ones that already
//! exist keep working; the config check lists them so the operator knows.

use crate::cli::status::report::{Item, Level};
use crate::util::account_rule::has_uuid_shape;

/// One warning per account, static or dynamic, named like a UUID. The static
/// ones come from the configuration itself, so they are listed even when the
/// store cannot be opened (the addresses item says so).
pub(super) fn items(config: &crate::config::Config) -> Vec<Item> {
	let mut names: Vec<String> = config
		.accounts
		.iter()
		.map(|account| account.name.clone())
		.collect();
	if let Ok(store) = crate::directory_store::AccountStore::open(
		&config.data_dir,
		config.domains.clone(),
		config.domain_aliases.clone(),
		config.accounts.clone(),
	) {
		names.extend(store.account_views().into_iter().map(|(name, _, _)| name));
	}
	names.retain(|name| has_uuid_shape(name));
	names.sort();
	names.dedup();
	names
		.into_iter()
		.map(|name| {
			Item::new(
				"account names",
				Level::Warn,
				format!(
					"account \"{}\" is named like a UUID, which a new account can no longer be; it keeps working",
					crate::util::address_reason::shorten(&name)
				),
			)
		})
		.collect()
}
