//! The internal identifier of a tenant, and where it is kept.
//!
//! A [`TenantId`] is a UUID version 7 that a named `[[tenant]]` receives the
//! first time `serve` starts with that name in `mail.toml`, and that never
//! changes after that. Everything the server keeps per tenant (the quota
//! counters, the submission limiters, the suppression list) is indexed by it,
//! so the position of the block in the file and the spelling of the name stop
//! mattering to what is stored.
//!
//! # Where it lives
//!
//! In `<data_dir>/tenant-ids.toml`, not in `mail.toml`: the operator is never
//! asked for an identifier. The file holds one `[[tenant]]` row per tenant that
//! exists (`id`, `name`, `created_at`) and one `[[tombstone]]` row (`id`,
//! `name`, `deleted_at`) for every identifier that was retired. It is written
//! through a staging file and a rename, readable by its owner alone, and only
//! while the lock `.tenant-ids.lock` is held.
//!
//! # What changes it
//!
//! * A name seen for the first time gets a new identifier.
//! * A name that is in the registry keeps its identifier, whatever its
//!   position in `mail.toml`.
//! * A tenant that is no longer in `mail.toml` is retired: its row becomes a
//!   tombstone, and its identifier is never given again. If a tenant with the
//!   same name comes back, it is a new tenant and receives a new identifier.
//! * `epistle storage tenant-ids rename OLD NEW` gives the row of `OLD` the
//!   name `NEW` and keeps the identifier. This is the only way a tenant
//!   survives a change of name: without it, the new name is a new tenant and
//!   the old one is retired.
//!
//! # Tenants without a name
//!
//! The `name` of a `[[tenant]]` is optional, and a tenant without one has
//! nothing to be recognised by. It receives an identifier made from its
//! position in `mail.toml`, in memory only: it is not written to the registry,
//! and it names a different tenant if the blocks are reordered. Give the tenant
//! a name to make its identifier stable.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;

use crate::config::Tenant;

mod assign;
mod registry;
pub use assign::Assigned;

/// The internal identifier of a tenant: a UUID version 7, given once and
/// never reused. It is opaque, not a secret and not a credential, and no user
/// is asked for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TenantId(Uuid);

impl TenantId {
	/// A fresh identifier.
	pub fn new() -> Self {
		Self(Uuid::now_v7())
	}

	/// The identifier a name has when no registry gives it one: the first 16
	/// bytes of the SHA-256 of its lower-case form, marked as a version 7
	/// UUID. The same name always gives the same identifier, which is what
	/// lets in-memory configurations (tests, a command run before the server
	/// has ever started) agree with each other. It is never written down.
	fn derived_named(name: &str) -> Self {
		let digest =
			ring::digest::digest(&ring::digest::SHA256, name.to_ascii_lowercase().as_bytes());
		let mut bytes = [0u8; 16];
		bytes.copy_from_slice(&digest.as_ref()[..16]);
		bytes[6] = (bytes[6] & 0x0f) | 0x70;
		bytes[8] = (bytes[8] & 0x3f) | 0x80;
		Self(Uuid::from_bytes(bytes))
	}

	/// The identifier of the tenant without a name at `position` in
	/// `mail.toml`. It is not a version 7 UUID, so it cannot be mistaken for
	/// one that was given, and it is never written down.
	fn at_position(position: usize) -> Self {
		Self(Uuid::from_u128(position as u128 + 1))
	}
}

impl Default for TenantId {
	fn default() -> Self {
		Self::new()
	}
}

impl fmt::Display for TenantId {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		fmt::Display::fmt(&self.0.hyphenated(), f)
	}
}

/// The text is not a tenant identifier: a UUID of version 7 in its
/// hyphenated form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidTenantId;

impl fmt::Display for InvalidTenantId {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.write_str("not a tenant identifier (a version 7 UUID)")
	}
}

impl std::error::Error for InvalidTenantId {}

impl FromStr for TenantId {
	type Err = InvalidTenantId;

	fn from_str(text: &str) -> Result<Self, Self::Err> {
		// 36 characters is the hyphenated form; the parser also takes the
		// simple, braced and URN forms, which are not written anywhere.
		if text.len() != 36 {
			return Err(InvalidTenantId);
		}
		let uuid = Uuid::parse_str(text).map_err(|_| InvalidTenantId)?;
		if uuid.get_version_num() != 7 {
			return Err(InvalidTenantId);
		}
		Ok(Self(uuid))
	}
}

impl Serialize for TenantId {
	fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
		serializer.collect_str(self)
	}
}

impl<'de> Deserialize<'de> for TenantId {
	fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
		let text = String::deserialize(deserializer)?;
		text.parse().map_err(serde::de::Error::custom)
	}
}

/// The identifier of each `[[tenant]]` of a configuration, in the order of
/// the file. Built by [`TenantIds::assign`] (what `serve` uses),
/// [`TenantIds::resolve`] (a read that writes nothing) or
/// [`TenantIds::derived`] (no registry at all).
#[derive(Debug, Clone, Default)]
pub struct TenantIds {
	ids: Vec<TenantId>,
}

impl TenantIds {
	/// Identifiers that no registry stores: a named tenant gets the one its
	/// name derives, an unnamed one the one its position derives. Equal
	/// configurations give equal identifiers, so in-memory runs agree.
	pub fn derived(tenants: &[Tenant]) -> Self {
		let ids = tenants
			.iter()
			.enumerate()
			.map(|(position, tenant)| match &tenant.name {
				Some(name) => TenantId::derived_named(name),
				None => TenantId::at_position(position),
			})
			.collect();
		Self { ids }
	}

	/// The identifier of the tenant at `position` of the configuration these
	/// identifiers were made from. A position past the end (identifiers made
	/// from another list) gets the identifier of an unnamed tenant there.
	pub fn at(&self, position: usize) -> TenantId {
		self.ids
			.get(position)
			.copied()
			.unwrap_or_else(|| TenantId::at_position(position))
	}
}

#[cfg(test)]
mod tests;
