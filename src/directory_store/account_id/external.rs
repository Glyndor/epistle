//! The identifier of an account that an external directory lists.
//!
//! The accounts of the SQL and LDAP directories are not made by epistle, so
//! their identifier cannot be given when the account is created: it is given
//! the first time a load of the directory lists the name, and kept in
//! `<data_dir>/account-ids-external.toml`, a file of the same shape as the
//! registry (see `registry`) that has its own lock. Every later load,
//! and every start, reads the same identifier back.
//!
//! A name that a load no longer lists is retired: its entry becomes a
//! tombstone, and a name that is listed again later receives a new identifier,
//! so whoever takes the name of an account that was dropped from the directory
//! does not inherit what the identifier names. A name that a static or a
//! dynamic account holds, and a name of the LDAP directory that the SQL one
//! holds too, gets none: the account that wins the name is the one that
//! counts.
//!
//! The file is written only when a load changes it. The identifiers a load
//! issued are published only after the file holds them, so a record never
//! carries an identifier that a restart would not find again. A file that
//! cannot be read or written is logged and leaves the accounts as they were:
//! the ones already known keep their identifier, a new one has none until the
//! next load succeeds.
//!
//! The directories do not tell epistle that a row was dropped and made again
//! between two loads, or while the server was off: such an account keeps its
//! identifier.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;

use super::AccountId;
use super::registry::{self, Registry, Source};
use crate::directory_store::AccountStore;
use crate::storage::locked::edit;

/// The identifiers of the accounts of the SQL and LDAP directories, by name.
#[derive(Debug, Default)]
pub(in crate::directory_store) struct ExternalIds {
	sql: HashMap<String, AccountId>,
	ldap: HashMap<String, AccountId>,
}

impl ExternalIds {
	/// Replace what is known about the accounts of `source`.
	fn set(&mut self, source: Source, ids: HashMap<String, AccountId>) {
		match source {
			Source::Sql => self.sql = ids,
			_ => self.ldap = ids,
		}
	}

	/// The identifier of the account called exactly `name`; the SQL
	/// directory's wins.
	pub(in crate::directory_store) fn exact(&self, name: &str) -> Option<AccountId> {
		self.sql.get(name).or_else(|| self.ldap.get(name)).copied()
	}

	/// The identifier of the one account whose name equals `name` without
	/// regard to ASCII case. Two accounts that match give none: the name does
	/// not say which one is meant.
	pub(in crate::directory_store) fn folded(&self, name: &str) -> Option<AccountId> {
		let mut found = self
			.sql
			.iter()
			.chain(self.ldap.iter())
			.filter(|(held, _)| held.eq_ignore_ascii_case(name))
			.map(|(_, id)| *id);
		let first = found.next()?;
		found.next().is_none().then_some(first)
	}

	/// Whether a directory account that `shadowed` does not hide holds `id`.
	/// An LDAP name that the SQL directory lists too is hidden by it.
	pub(in crate::directory_store) fn holds(
		&self,
		id: AccountId,
		shadowed: impl Fn(&str) -> bool,
	) -> bool {
		let ldap = self
			.ldap
			.iter()
			.filter(|(name, _)| !self.sql.contains_key(*name));
		self.sql
			.iter()
			.chain(ldap)
			.any(|(name, held)| *held == id && !shadowed(name))
	}

	/// Every name with its identifier, the LDAP directory's first so that a
	/// collector that keeps the last one keeps the SQL directory's.
	pub(in crate::directory_store) fn all(&self) -> impl Iterator<Item = (String, AccountId)> + '_ {
		self.ldap
			.iter()
			.chain(self.sql.iter())
			.map(|(name, id)| (name.clone(), *id))
	}
}

/// A directory that was known by fewer names than this is never held back.
const GUARD_FLOOR: usize = 4;

/// A load that lists fewer than `known / GUARD_FRACTION_DIVISOR` of the names a
/// directory was known by is taken for a partial answer (an LDAP server that
/// replies halfway, a truncated query), so it retires nothing: retiring would
/// invalidate the identifiers that application and masked passwords carry.
const GUARD_FRACTION_DIVISOR: usize = 2;

/// How `apply` went, besides the identifiers.
struct Applied {
	ids: HashMap<String, AccountId>,
	changed: bool,
	/// The `(known, listed)` counts when the guard held the retirements back.
	held_back: Option<(usize, usize)>,
}

/// Give each of `names` the identifier `registry` holds for it under `source`,
/// issue one to a name that has none and retire the entries of `source` whose
/// name is not listed, unless the load came back short (see `GUARD_FLOOR`).
/// Says whether the registry changed.
fn apply(registry: &mut Registry, source: Source, names: &[String], now: &str) -> Applied {
	let listed: HashSet<&str> = names.iter().map(String::as_str).collect();
	let known = registry
		.accounts
		.iter()
		.filter(|entry| entry.source == source)
		.count();
	let short = known >= GUARD_FLOOR && listed.len() < known / GUARD_FRACTION_DIVISOR;
	let gone: Vec<(AccountId, String)> = if short {
		Vec::new()
	} else {
		registry
			.accounts
			.iter()
			.filter(|entry| entry.source == source && !listed.contains(entry.name.as_str()))
			.map(|entry| (entry.id, entry.name.clone()))
			.collect()
	};
	let mut changed = !gone.is_empty();
	for (id, name) in &gone {
		registry.retire(*id, name, now);
	}
	let mut ids = HashMap::new();
	for name in names {
		if ids.contains_key(name) {
			continue;
		}
		let id = match registry.live(source, name) {
			Some(entry) => entry.id,
			None => {
				let id = AccountId::new();
				registry.insert(id, name, source, now);
				changed = true;
				id
			}
		};
		ids.insert(name.clone(), id);
	}
	Applied {
		ids,
		changed,
		held_back: short.then_some((known, listed.len())),
	}
}

impl AccountStore {
	/// Settle the identifiers of the accounts the SQL directory lists now.
	/// A no-op unless this store runs [`AccountStore::assign_account_ids`].
	pub(in crate::directory_store) fn track_sql_ids(&self, names: &[String]) {
		self.track_external(Source::Sql, names);
	}

	/// Settle the identifiers of the accounts the LDAP directory lists now.
	/// A no-op unless this store runs [`AccountStore::assign_account_ids`].
	pub(in crate::directory_store) fn track_ldap_ids(&self, names: &[String]) {
		self.track_external(Source::Ldap, names);
	}

	fn track_external(&self, source: Source, names: &[String]) {
		if !self.keeps_external_ids.load(Ordering::Relaxed) {
			return;
		}
		let names = self.without_shadowed(source, names);
		match self.settle_external(source, &names) {
			Ok(ids) => self
				.external_ids
				.write()
				.expect("store lock")
				.set(source, ids),
			Err(error) => {
				self.note_ids_incomplete();
				tracing::error!(
					%error,
					"the identifiers of the accounts of an external directory cannot be recorded; accounts that were not known keep none until the next load, and the file must be repaired or removed"
				);
			}
		}
		self.publish_ids(&self.dynamic.read().expect("store lock"));
	}

	/// `names` without the ones another source holds and wins: a static or a
	/// dynamic account, and for the LDAP directory a name of the SQL one.
	fn without_shadowed(&self, source: Source, names: &[String]) -> Vec<String> {
		let dynamic = self.dynamic.read().expect("store lock");
		let sql = self.sql_accounts.read().expect("store lock");
		names
			.iter()
			.filter(|name| {
				!self
					.static_accounts
					.iter()
					.any(|account| account.name.eq_ignore_ascii_case(name))
					&& !dynamic
						.iter()
						.any(|account| account.name.eq_ignore_ascii_case(name))
					&& !(source == Source::Ldap
						&& sql
							.iter()
							.any(|account| account.name.eq_ignore_ascii_case(name)))
			})
			.cloned()
			.collect()
	}

	/// Read the registry of the external directories, change it as `names`
	/// ask and write it, under its own lock, only when something changed. The
	/// identifiers it holds afterwards are the answer.
	fn settle_external(
		&self,
		source: Source,
		names: &[String],
	) -> std::io::Result<HashMap<String, AccountId>> {
		let path = registry::external_path(self.data_dir());
		let now = registry::now();
		// Look first, without the lock and without writing, so a load that
		// changes nothing leaves the file alone.
		let mut looked = Registry::load(&path)?;
		let first = apply(&mut looked, source, names, &now);
		if let Some((known, listed)) = first.held_back {
			self.note_ids_incomplete();
			tracing::warn!(
				source = ?source,
				known,
				listed,
				"a load of an external directory came back short; no account identifier of it was retired"
			);
		}
		if !first.changed {
			super::recover::mark_retired(self.data_dir(), &looked);
			return Ok(first.ids);
		}
		let mut settled = HashMap::new();
		edit(
			&path,
			|text| {
				toml::from_str::<Registry>(text).map_err(|_| {
					std::io::Error::new(
						std::io::ErrorKind::InvalidData,
						format!(
							"{} cannot be parsed; repair or remove it",
							registry::EXTERNAL_FILE
						),
					)
				})
			},
			|state| {
				toml::to_string_pretty(state).map_err(|error| {
					std::io::Error::new(std::io::ErrorKind::InvalidData, error.to_string())
				})
			},
			Registry::default,
			|state: &mut Registry| -> std::io::Result<()> {
				settled = apply(state, source, names, &now).ids;
				super::recover::mark_retired(self.data_dir(), state);
				Ok(())
			},
		)
		.map_err(std::io::Error::from)?;
		Ok(settled)
	}
}
