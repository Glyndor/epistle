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
//! * **Immutable.** Editing or re-reading an account keeps it.
//! * **Never reused.** When an account goes away its identifier is retired in
//!   the registry, and a later account with the same name receives a new one.
//!
//! What it is not: a secret, and a credential. Knowing an identifier grants
//! nothing, and no user is ever asked to type one. People keep using the name
//! and the addresses; the identifier is for the server's own records and for
//! the opaque `accountId` and `id` that JMAP and SCIM clients are shown.
//!
//! # Where it lives
//!
//! Three copies are kept for an account made by the API or the CLI (a
//! "dynamic" account), because an older release that rewrites `accounts.toml`
//! drops a field it does not know:
//!
//! 1. the `id` field of the account's row in `accounts.toml`;
//! 2. the marker file `accounts/<name>/account.id`, which holds the identifier
//!    and a newline. It is written when the account has a directory, which the
//!    first delivery of mail makes; creating an account does not make one;
//! 3. an entry in `<data_dir>/account-ids.toml`, the registry, which also holds
//!    the tombstones of retired identifiers.
//!
//! An account declared in `mail.toml` (a "static" account) has only the
//! registry entry.
//!
//! An account that the SQL or the LDAP directory lists has an entry too, in the
//! sibling file `<data_dir>/account-ids-external.toml`, which has the shape of
//! the registry and its own lock (see `external`). It is given when a load of
//! the directory first lists the name, read back on every later load and every
//! start, and retired when a load stops listing the name.
//!
//! # Which copy wins
//!
//! An identifier counts when the registry names one for the account, the
//! marker does not name a different one, the registry has no tombstone for it
//! and `accounts.toml`, when its row has the field, agrees. A marker that is
//! absent does not retire the identifier as long as the row carries the same
//! one; without the row and without the marker nothing shows that the account
//! is the one the registry knew. In every other case the account gets a new
//! identifier, the old ones are retired (never one the registry lists for
//! another account) and the server logs a warning that names the account by
//! its log pseudonym. This pass runs when `serve` starts and again on every
//! creation, under the lock of `accounts.toml`, so an account removed while an
//! older release was running, or one whose directory was put back from a copy,
//! cannot take back the identifier of its former owner.
//!
//! # Order of the writes
//!
//! The registry is written first, then `accounts.toml` (by the store, right
//! after), and the marker last, as a best effort. A failure between them never
//! leaves a copy that the next start reads as a different account: a registry
//! entry whose account was not written is retired at the next start, and a
//! marker that could not be written is tried again.
//!
//! The identifier is read by `epistle account show`, by the account listing of
//! the API, by [`crate::log_id`], which derives the account's log pseudonym
//! from it, and by JMAP and SCIM, which show it to a client as `accountId` and
//! `id` (see [`wire_id`]).

use std::fmt;
use std::path::Path;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;

mod assign;
mod cache;
mod external;
pub(crate) mod folder;
pub(crate) mod layout;
mod lookup;
mod sql;
pub(crate) use sql::sql_account_ids;
pub(in crate::directory_store) mod marker;
mod reconcile;
mod recorded;
mod recover;
mod registry;
mod stamp;
mod startup;
mod unmarked;
mod wire;
pub(in crate::directory_store) use external::ExternalIds;
pub use lookup::IdMatch;
pub use stamp::{current_id, same_owner, stored_id};
pub use startup::IdSummary;
pub(in crate::directory_store) use startup::static_ids_on_disk;
pub use wire::{WireRefusal, WireTarget, wire_id};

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

	/// The 16 bytes of the identifier, which the log pseudonym is derived
	/// from.
	pub fn as_bytes(&self) -> &[u8; 16] {
		self.0.as_bytes()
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

/// The identifier in the marker file of the account `name` (see the module
/// documentation), `None` when the account has no directory, no marker, or a
/// marker that is not an identifier. Files an account keeps in its own
/// directory compare it with the identifier they were written for.
pub fn marker_id(data_dir: &Path, name: &str) -> Option<AccountId> {
	marker::read(data_dir, name).id()
}

/// Reads the optional `id` of an `accounts.toml` row. A value that is not an
/// identifier reads as no identifier, whatever its type (a string that is
/// not a UUID, a number, a list), so a hand edit cannot keep the store from
/// opening; the startup pass then gives the account a valid one.
pub(crate) fn lenient<'de, D: Deserializer<'de>>(
	deserializer: D,
) -> Result<Option<AccountId>, D::Error> {
	let value = Option::<toml::Value>::deserialize(deserializer)?;
	Ok(value.and_then(|value| value.as_str().and_then(|text| text.parse().ok())))
}

/// Whether a record that stored `stored` as the identifier of its account
/// still belongs to the account that holds `current` under that name today.
/// A record or an account without an identifier cannot be told apart from its
/// holder, so it counts as the same: only two identifiers that differ show a
/// name that went to another account.
pub fn same_holder(stored: Option<AccountId>, current: Option<AccountId>) -> bool {
	match (stored, current) {
		(Some(stored), Some(current)) => stored == current,
		_ => true,
	}
}

#[cfg(test)]
mod tests;
