//! Accounts whose name has the shape of a UUID. A new account cannot be given
//! such a name, since it is kept for identifiers, but the ones that already
//! exist keep working; the config check lists them so the operator knows.

use crate::cli::status::report::{Item, Level};
use crate::util::account_rule::has_uuid_shape;

/// One warning per account, static or dynamic, named like a UUID. Nothing
/// when there is none or the store cannot be read (the addresses item already
/// says so).
pub(super) fn items(config: &crate::config::Config) -> Vec<Item> {
	let Ok(store) = crate::directory_store::AccountStore::open(
		&config.data_dir,
		config.domains.clone(),
		config.domain_aliases.clone(),
		config.accounts.clone(),
	) else {
		return Vec::new();
	};
	let mut names: Vec<String> = store
		.account_views()
		.into_iter()
		.map(|(name, _, _)| name)
		.filter(|name| has_uuid_shape(name))
		.collect();
	names.sort();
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
