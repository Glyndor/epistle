//! The identifier written next to an account name in a record.
//!
//! A record that names an account (a held submission, a spool envelope, a
//! delivery record, a vacation setting) also keeps the identifier the account
//! held when the record was written, in an optional field. The name stays the
//! key and every reader keeps using it; the identifier only lets a reader that
//! would otherwise hand a record to whoever now holds the name tell the
//! account that wrote it from a later one.
//!
//! A record without the field (written before it existed, or for an account
//! that had no identifier) belongs to whoever holds the name, as it always
//! did. A field that is not an identifier reads as no field, so a hand edit
//! cannot make a record unreadable.

use serde::{Deserialize, Deserializer};

use super::AccountId;

/// The identifier the account `name` holds now, when the process knows it:
/// only the server publishes them, so a command-line run and a unit test see
/// none unless they bind one. `None` is written as an absent field.
pub fn current_id(name: &str) -> Option<AccountId> {
	crate::log_id::id_of(name)
}

/// Whether a record that kept `stored` belongs to an account that holds
/// `current` now. It does unless both are known and differ: with either side
/// unknown the name decides, as before.
pub fn same_owner(stored: Option<AccountId>, current: Option<AccountId>) -> bool {
	match (stored, current) {
		(Some(stored), Some(current)) => stored == current,
		_ => true,
	}
}

/// Reads the optional identifier field of a JSON record. A value that is not
/// an identifier (another type, a string that is not a version 7 UUID) reads
/// as no identifier.
pub fn stored_id<'de, D: Deserializer<'de>>(
	deserializer: D,
) -> Result<Option<AccountId>, D::Error> {
	let value = Option::<serde_json::Value>::deserialize(deserializer)?;
	Ok(value.and_then(|value| value.as_str().and_then(|text| text.parse().ok())))
}
