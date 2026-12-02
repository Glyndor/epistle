//! The internal identifier of an account, and where it is kept.
//!
//! An [`AccountId`] is a UUID version 7 that is given to an account once, when
//! it is created (or, for an account that predates the identifier, the first
//! time the server starts), and that never changes after that.
//!
//! What it guarantees:
//!
//! * **Unique.** No two accounts, live or retired, hold the same identifier.
//! * **Opaque.** The bytes carry no meaning to a reader. A version 7 UUID does
//!   begin with a creation time, so the identifier is not a way to hide when
//!   an account was made.
//! * **Immutable.** Renaming, editing or re-reading an account keeps it.
//! * **Never reused.** When an account goes away its identifier is retired in
//!   the registry, and a later account with the same name receives a new one.
//!
//! What it is not: a secret, and a credential. Knowing an identifier grants
//! nothing, and no user is ever asked to type one. People keep using the name
//! and the addresses; the identifier is for the server's own records.
//!
//! # Where it lives
//!
//! Three copies are kept for an account made by the API or the CLI (a
//! "dynamic" account), because an older release that rewrites `accounts.toml`
//! drops a field it does not know:
//!
//! 1. the `id` field of the account's row in `accounts.toml`;
//! 2. the marker file `accounts/<name>/account.id`, which holds the identifier
//!    and a newline and is created together with the account;
//! 3. an entry in `<data_dir>/account-ids.toml`, the registry, which also holds
//!    the tombstones of retired identifiers.
//!
//! An account declared in `mail.toml` (a "static" account) has only the
//! registry entry.
//!
//! # Which copy wins
//!
//! An identifier counts only when the registry and the marker name the same
//! one, the registry has no tombstone for it and `accounts.toml`, when it has
//! the field, agrees. In every other case the account gets a new identifier,
//! the old ones are retired and the server logs a warning that names the
//! account by its log pseudonym. This pass runs when `serve` starts and again
//! on every creation, under the lock of `accounts.toml`, so an account removed
//! while an older release was running, or one whose directory was put back
//! from a copy, cannot take back the identifier of its former owner.
//!
//! Nothing reads the identifier yet apart from `epistle account show` and the
//! account listing of the API.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;

mod assign;
mod marker;
mod reconcile;
mod registry;
mod startup;
pub use startup::IdSummary;
pub(in crate::directory_store) use startup::static_ids_on_disk;

/// The internal identifier of an account: a UUID version 7, given once and
/// never reused. It is opaque, not a secret and not a credential, and no user
/// is asked for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AccountId(Uuid);

impl AccountId {
	/// A fresh identifier.
	pub fn new() -> Self {
		Self(Uuid::now_v7())
	}
}

impl Default for AccountId {
	fn default() -> Self {
		Self::new()
	}
}

impl fmt::Display for AccountId {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		fmt::Display::fmt(&self.0.hyphenated(), f)
	}
}

/// The text is not an account identifier: a UUID of version 7 in its
/// hyphenated form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidAccountId;

impl fmt::Display for InvalidAccountId {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.write_str("not an account identifier (a version 7 UUID)")
	}
}

impl std::error::Error for InvalidAccountId {}

impl FromStr for AccountId {
	type Err = InvalidAccountId;

	fn from_str(text: &str) -> Result<Self, Self::Err> {
		// 36 characters is the hyphenated form; the parser also takes the
		// simple, braced and URN forms, which are not written anywhere.
		if text.len() != 36 {
			return Err(InvalidAccountId);
		}
		let uuid = Uuid::parse_str(text).map_err(|_| InvalidAccountId)?;
		if uuid.get_version_num() != 7 {
			return Err(InvalidAccountId);
		}
		Ok(Self(uuid))
	}
}

impl Serialize for AccountId {
	fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
		serializer.collect_str(self)
	}
}

impl<'de> Deserialize<'de> for AccountId {
	fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
		let text = String::deserialize(deserializer)?;
		text.parse().map_err(serde::de::Error::custom)
	}
}

/// Reads the optional `id` of an `accounts.toml` row. A string that is not an
/// identifier reads as no identifier, so a hand edit cannot keep the store
/// from opening; the startup pass then gives the account a valid one.
pub(in crate::directory_store) fn lenient<'de, D: Deserializer<'de>>(
	deserializer: D,
) -> Result<Option<AccountId>, D::Error> {
	let text = Option::<String>::deserialize(deserializer)?;
	Ok(text.and_then(|text| text.parse().ok()))
}

#[cfg(test)]
mod tests;
