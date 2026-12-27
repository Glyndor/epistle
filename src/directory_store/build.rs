//! Builder helpers for [`super::AccountStore::build_directory`].
//!
//! Split into a sibling module so `mod.rs` stays under the per-file
//! code-line budget. Every helper is a free function on borrowed
//! slices — the lifetime annotation is `'a` for both inputs and the
//! returned iterator, which keeps the call site (`build_directory`)
//! one-line and avoids re-allocating an intermediate `Vec` only to
//! re-iterate it into a builder.
//!
//! The precedence on a name collision (static > dynamic > SQL > LDAP)
//! is the same convention `AccountStore::build_directory` already
//! uses for the address map and the password-hash map: later chains
//! overwrite earlier ones, because the directory's `HashMap` keeps
//! the last writer.

use std::collections::HashSet;

use crate::config::{Account, Protocol};
use crate::smtp::scram::ScramStored;

use super::{DynamicAccount, LdapAccount, SqlAccount};

/// `(address, account)` pairs for every account across all sources.
/// LDAP first, SQL next, then static config, then dynamic, so static
/// config takes precedence over the external directories (the directory's
/// maps keep the last writer). A dynamic account does not: an address an
/// external directory holds stays with it. Between
/// static and dynamic accounts the first claim of an address wins (static
/// before dynamic, file order within each): a later claim stays on disk
/// and is reported by `AccountStore::address_collisions`.
pub(super) fn address_accounts<'a>(
	ldap: &'a [LdapAccount],
	sql: &'a [SqlAccount],
	static_accounts: &'a [Account],
	dynamic: &'a [DynamicAccount],
) -> Vec<(String, String)> {
	// An address an external directory holds is not taken from it by a
	// dynamic account, whatever order they were loaded in: the external
	// directory refreshes on a timer, so the account may have been created
	// before the directory listed the address.
	let external: HashSet<String> = ldap
		.iter()
		.flat_map(|account| account.addresses.iter())
		.chain(sql.iter().flat_map(|account| account.addresses.iter()))
		.map(|address| crate::util::address::normalize(address))
		.collect();
	ldap.iter()
		.flat_map(|account| {
			account
				.addresses
				.iter()
				.map(|address| (address.clone(), account.name.clone()))
		})
		.chain(sql.iter().flat_map(|account| {
			account
				.addresses
				.iter()
				.map(|address| (address.clone(), account.name.clone()))
		}))
		.chain(first_claims(static_accounts, dynamic, &external))
		.collect()
}

/// Static then dynamic `(address, account)` pairs, keeping only the first
/// claim of each address in its stored form.
fn first_claims<'a>(
	static_accounts: &'a [Account],
	dynamic: &'a [DynamicAccount],
	external: &'a HashSet<String>,
) -> impl Iterator<Item = (String, String)> + 'a {
	let mut seen = HashSet::new();
	let static_names: HashSet<&str> = static_accounts
		.iter()
		.map(|account| account.name.as_str())
		.collect();
	static_accounts
		.iter()
		.map(|account| (&account.addresses, &account.name))
		.chain(
			dynamic
				.iter()
				.map(|account| (&account.addresses, &account.name)),
		)
		.flat_map(|(addresses, name)| addresses.iter().map(move |a| (a.clone(), name.clone())))
		.filter(move |(address, _)| seen.insert(crate::util::address::normalize(address)))
		.filter(move |(address, name)| {
			// Static config still wins over the external directories; a
			// dynamic claim on an address they hold, or on a tagged form of it,
			// does not.
			static_names.contains(name.as_str())
				|| !super::mutators::claim_forms(address)
					.iter()
					.any(|form| external.contains(form))
		})
}

/// `(account, hash)` pairs for every account with a stored argon2id
/// password hash. The dynamic row wins on a name collision: the
/// dynamic chain runs last and overwrites whatever the static or SQL
/// chain wrote.
pub(super) fn password_hashes<'a>(
	sql: &'a [SqlAccount],
	static_accounts: &'a [Account],
	dynamic: &'a [DynamicAccount],
) -> Vec<(String, String)> {
	sql.iter()
		.filter_map(|account| {
			account
				.password_hash
				.as_ref()
				.map(|hash| (account.name.clone(), hash.clone()))
		})
		.chain(static_accounts.iter().filter_map(|account| {
			account
				.password_hash
				.as_ref()
				.map(|hash| (account.name.clone(), hash.clone()))
		}))
		.chain(
			dynamic
				.iter()
				.map(|account| (account.name.clone(), account.password_hash.clone())),
		)
		.collect()
}

/// The name of every account held outside LDAP, with or without a password.
pub(super) fn local_names<'a>(
	sql: &'a [SqlAccount],
	static_accounts: &'a [Account],
	dynamic: &'a [DynamicAccount],
) -> impl Iterator<Item = String> + 'a {
	sql.iter()
		.map(|account| account.name.clone())
		.chain(static_accounts.iter().map(|account| account.name.clone()))
		.chain(dynamic.iter().map(|account| account.name.clone()))
}

/// Per-account protocol allowlist. Absent entries are "every protocol
/// authenticates" — the default for accounts that never opted into
/// the restriction.
pub(super) fn allowed_protocols<'a>(
	static_accounts: &'a [Account],
	dynamic: &'a [DynamicAccount],
) -> impl Iterator<Item = (String, Vec<Protocol>)> + 'a {
	static_accounts
		.iter()
		.filter_map(|account| {
			account
				.allowed_protocols
				.as_ref()
				.map(|set| (account.name.clone(), set.clone()))
		})
		.chain(dynamic.iter().filter_map(|account| {
			account
				.allowed_protocols
				.as_ref()
				.map(|set| (account.name.clone(), set.clone()))
		}))
}

/// Names of administratively-disabled accounts (set rebuilt on every
/// directory swap; see `authenticate_local` for the rejection path).
pub(super) fn disabled(dynamic: &[DynamicAccount]) -> HashSet<String> {
	dynamic
		.iter()
		.filter(|account| account.disabled)
		.map(|account| account.name.clone())
		.collect()
}

/// The accounts whose sending is off and the accounts whose receiving is
/// off, as `(send_off, receive_off)`, across the static and the dynamic
/// accounts. An account that never set either is in neither.
pub(super) fn switches_off(
	static_accounts: &[Account],
	dynamic: &[DynamicAccount],
) -> (Vec<String>, Vec<String>) {
	let rows = static_accounts
		.iter()
		.map(|account| (&account.name, account.send, account.receive))
		.chain(
			dynamic
				.iter()
				.map(|account| (&account.name, account.send, account.receive)),
		);
	let (mut send_off, mut receive_off) = (Vec::new(), Vec::new());
	for (name, send, receive) in rows {
		if send == Some(false) {
			send_off.push(name.clone());
		}
		if receive == Some(false) {
			receive_off.push(name.clone());
		}
	}
	(send_off, receive_off)
}

/// SCRAM-SHA-256 credentials per dynamic account (only dynamic
/// accounts carry SCRAM — derived from the plaintext password at
/// set time).
pub(super) fn scram(dynamic: &[DynamicAccount]) -> Vec<(String, ScramStored)> {
	dynamic
		.iter()
		.filter_map(|account| {
			account
				.scram
				.clone()
				.map(|stored| (account.name.clone(), stored))
		})
		.collect()
}

/// TOTP secrets per dynamic account (RFC 6238; `None` leaves 2FA
/// disabled), opened with `crypto` when they are stored sealed.
pub(super) fn totp(
	dynamic: &[DynamicAccount],
	crypto: &crate::storage::MessageCrypto,
) -> Vec<(String, String)> {
	dynamic
		.iter()
		.filter_map(|account| {
			account
				.totp_secret
				.as_deref()
				.map(|stored| (account.name.clone(), super::set_totp::open(crypto, stored)))
		})
		.collect()
}

/// The display name of every account that has one. A dynamic account stands
/// in front of a static one with the same name, as in
/// `AccountStore::display_name`.
pub(super) fn display_names(
	static_accounts: &[Account],
	dynamic: &[DynamicAccount],
) -> Vec<(String, String)> {
	static_accounts
		.iter()
		.filter(|account| !dynamic.iter().any(|other| other.name == account.name))
		.map(|account| (&account.name, &account.display_name))
		.chain(
			dynamic
				.iter()
				.map(|account| (&account.name, &account.display_name)),
		)
		.filter_map(|(name, shown)| {
			Some((
				name.clone(),
				super::display_name::publishable(shown.as_deref()?)?,
			))
		})
		.collect()
}

/// Per-account storage quota (bytes) for every dynamic account that
/// carries one. `None` is omitted so the rebuilt directory falls back to
/// the domain quota and the server default, the same chain
/// `Account::quota_bytes = None` already takes in `Directory::quota_for`.
pub(super) fn quota_bytes(dynamic: &[DynamicAccount]) -> Vec<(String, u64)> {
	dynamic
		.iter()
		.filter_map(|account| {
			account
				.quota_bytes
				.map(|bytes| (account.name.clone(), bytes))
		})
		.collect()
}

/// Per-account `save_sent` preference for every dynamic account that
/// carries an explicit override (`Some(true)` or `Some(false)`).
/// Accounts with `save_sent = None` (the default and the value on
/// `accounts.toml` files written before the field existed) are
/// omitted, so the rebuilt directory resolves them as "no preference"
/// and the saver treats that as "on".
pub(super) fn save_sent(dynamic: &[DynamicAccount]) -> Vec<(String, bool)> {
	dynamic
		.iter()
		.filter_map(|account| account.save_sent.map(|value| (account.name.clone(), value)))
		.collect()
}

/// Catch-all domain to account pairs: static accounts first, then dynamic
/// ones. Both stores refuse a domain another account already catches, so
/// no pair overwrites another in the directory's map.
pub(super) fn catch_all<'a>(
	static_accounts: &'a [Account],
	dynamic: &'a [DynamicAccount],
) -> impl Iterator<Item = (String, String)> + 'a {
	let pairs = |name: &'a str, domains: &'a [String]| {
		domains
			.iter()
			.map(move |domain| (domain.clone(), name.to_string()))
	};
	static_accounts
		.iter()
		.flat_map(move |account| pairs(&account.name, &account.catch_all))
		.chain(
			dynamic
				.iter()
				.flat_map(move |account| pairs(&account.name, &account.catch_all)),
		)
}

/// Account to (forward targets, keep a local copy) for every account that
/// forwards. A dynamic account always keeps its local copy: the store has
/// no switch for pure forwarding.
pub(super) fn forwards<'a>(
	static_accounts: &'a [Account],
	dynamic: &'a [DynamicAccount],
) -> impl Iterator<Item = (String, (Vec<String>, bool))> + 'a {
	static_accounts
		.iter()
		.filter(|account| !account.forward.is_empty())
		.map(|account| {
			(
				account.name.clone(),
				(account.forward.clone(), account.forward_keep_local),
			)
		})
		.chain(
			dynamic
				.iter()
				.filter(|account| !account.forward.is_empty())
				.map(|account| (account.name.clone(), (account.forward.clone(), true))),
		)
}

/// The credential mark of each account a session may hold (see
/// `Directory::credential_mark`). A dynamic account's mark is its credential
/// generation. A static or SQL account's is a digest of the password hash that
/// sign-in uses for its name (see `password_hashes`), so a change made in the
/// database moves it, and a passwordless static account does not hide a SQL
/// hash of the same name. An LDAP account keeps
/// no credential here, so its mark is a fixed digest that holds for as long as
/// the account is listed: its removal is seen, its password change is not.
/// Later entries win, as they do for the password hashes.
pub(super) fn credential_marks(
	ldap: &[LdapAccount],
	sql: &[SqlAccount],
	static_accounts: &[Account],
	dynamic: &[DynamicAccount],
) -> Vec<(String, u64)> {
	// A name with a hash takes the mark of that hash only, as sign-in does, so
	// a passwordless account of the same name adds no entry of its own.
	let hashed = password_hashes(sql, static_accounts, &[]);
	let hashed_names: HashSet<&str> = hashed.iter().map(|(name, _)| name.as_str()).collect();
	let passwordless = sql
		.iter()
		.filter(|account| account.password_hash.is_none())
		.map(|account| account.name.as_str())
		.chain(
			static_accounts
				.iter()
				.filter(|account| account.password_hash.is_none())
				.map(|account| account.name.as_str()),
		)
		.filter(|name| !hashed_names.contains(name))
		.map(|name| (name.to_string(), super::credential_reset::digest_mark("")))
		.collect::<Vec<_>>();
	ldap.iter()
		.map(|account| {
			(
				account.name.clone(),
				super::credential_reset::digest_mark("ldap"),
			)
		})
		.chain(passwordless)
		.chain(
			hashed
				.into_iter()
				.map(|(name, hash)| (name, super::credential_reset::digest_mark(&hash))),
		)
		.chain(
			dynamic
				.iter()
				.map(|account| (account.name.clone(), dynamic_mark(account))),
		)
		.collect()
}

/// The mark of a dynamic account: its generation joined to its identifier. A
/// generation alone restarts at 0 when the account is removed and created
/// again under the same name, so a session of the removed one would match the
/// new one; the identifier is new for every creation.
fn dynamic_mark(account: &DynamicAccount) -> u64 {
	match account.id {
		Some(id) => super::credential_reset::digest_mark(&format!(
			"{id}\0{}",
			account.credential_generation
		)),
		None => account.credential_generation,
	}
}

#[cfg(test)]
mod tests;
