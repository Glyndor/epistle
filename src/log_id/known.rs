//! The identifier a name holds, as the process knows it.
//!
//! The same table that lets [`super::account`] derive a pseudonym from an
//! identifier answers the records that keep the identifier next to the name
//! (the held submissions, the spool envelopes, the delivery log, the vacation
//! setting). They only need the identifier the account holds now, and a
//! process that does not publish identifiers (a command, a unit test) has
//! none to give, which those records treat as an account without one.

use std::sync::PoisonError;

#[cfg(not(test))]
use super::PROCESS;
use super::Pseudonymizer;
use crate::directory_store::AccountId;

impl Pseudonymizer {
	/// The identifier bound to `name`, if any.
	pub fn id_of(&self, name: &str) -> Option<AccountId> {
		self.ids
			.read()
			.unwrap_or_else(PoisonError::into_inner)
			.get(name)
			.copied()
	}
}

/// What a test decided an account name holds, ahead of the process table.
#[cfg(test)]
static TEST_IDS: std::sync::Mutex<Vec<(String, AccountId)>> = std::sync::Mutex::new(Vec::new());

/// The identifier the account `name` holds, when the process knows it: only
/// the server publishes identifiers (see [`super::load_ids`]).
pub fn id_of(name: &str) -> Option<AccountId> {
	// A test never reads the process table: every test of the process opens
	// stores that publish their own identifiers for the same few names, and
	// what one of them stamped on a record would belong to another's account.
	// A test that needs an identifier forces it with `set_for_tests`.
	#[cfg(test)]
	{
		let forced = TEST_IDS.lock().unwrap_or_else(PoisonError::into_inner);
		forced
			.iter()
			.find(|(known, _)| known == name)
			.map(|(_, id)| *id)
	}
	#[cfg(not(test))]
	{
		PROCESS.get()?.id_of(name)
	}
}

/// Make `id_of(name)` answer `id` in a unit test, whatever the process table
/// says. Tests that use it pick names no other test uses.
#[cfg(test)]
pub(crate) fn set_for_tests(name: &str, id: AccountId) {
	let mut forced = TEST_IDS.lock().unwrap_or_else(PoisonError::into_inner);
	forced.retain(|(known, _)| known != name);
	forced.push((name.to_string(), id));
}
