//! Where the alarms of an account go.

use crate::directory_store::AccountStore;

/// The address the alarms of `account` go to: the first one declared for it
/// that it holds, the one the rest of the server takes as the account's. For an
/// account of an external directory, which declares no order, the smallest.
pub fn owner_of(store: &AccountStore, account: &str) -> Option<String> {
	let held = store.handle().current().addresses_for(account);
	let declared = store
		.static_view(account)
		.map(|found| found.addresses.clone())
		.or_else(|| store.dynamic(account).map(|found| found.addresses))
		.unwrap_or_default();
	declared
		.iter()
		.find_map(|first| {
			held.iter()
				.find(|address| address.eq_ignore_ascii_case(first))
		})
		.or_else(|| held.iter().min())
		.cloned()
}
