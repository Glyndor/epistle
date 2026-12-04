//! Stable pseudonyms for account names in server logs.
//!
//! A log line that names an account is personal data that outlives the
//! account: log files get shipped, archived and read by people who never
//! needed the mailbox owner's name. Log sites therefore identify an account
//! by a pseudonym under a per-server key kept in
//! `<data_dir>/log-pseudonym.key`. There are two formats:
//!
//! * **`acct-<32 hex>`**, the first 16 bytes of an HMAC-SHA256 over the 16
//!   bytes of the account's internal identifier ([`AccountId`]). It follows
//!   the account, not its name: an account that is removed and made again
//!   under the same name is a different account and gets a different
//!   pseudonym. This is the format of every account that holds an
//!   identifier ([`of`]).
//! * **`acct-<12 hex>`**, the first 6 bytes of an HMAC-SHA256 over the
//!   account name. It is what a log site that only has a name gets while the
//!   process knows no identifier for that name (an account that has none
//!   yet, a login that is not an account, a unit test), and what older
//!   releases wrote ([`legacy`]). `epistle account find-log-id` still maps
//!   it back, by name.
//!
//! A pseudonym is stable for one account on one server (the same account
//! always maps to the same string, so its lines can be followed), differs
//! between accounts and between servers, and cannot be reversed without the
//! key. Two caveats: a site that has an address and not a name writes the
//! name-derived form, so an account carries one pseudonym per form; and the
//! form changes when the account is given its identifier and when the
//! identifier is retired. The operator, who holds the key, maps in either
//! direction with `epistle account show <name>` and
//! `epistle account find-log-id <id>`.
//!
//! [`account`] takes a name, which is what most log sites have. The store
//! tells this module which identifier each account holds ([`load_ids`],
//! [`bind`], [`unbind`]) once the process has opened the key with [`init`];
//! until then, or for a name it does not know, [`account`] gives the legacy
//! form. The key of the data directory always wins over the throwaway one a
//! process uses before [`init`].

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::{OnceLock, PoisonError, RwLock};

use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};

use crate::directory_store::AccountId;

mod known;
pub use known::id_of;
#[cfg(test)]
pub(crate) use known::set_for_tests;

/// File under the data directory that holds the 32-byte pseudonym key.
const KEY_FILE: &str = "log-pseudonym.key";
/// Prefix that marks a string as a log pseudonym.
const PREFIX: &str = "acct-";
/// How many bytes of the MAC of a name are shown (twice that many hex
/// characters).
const LEGACY_BYTES: usize = 6;
/// How many bytes of the MAC of an identifier are shown.
const ID_BYTES: usize = 16;
/// Directory component under which every account root lives.
const ACCOUNTS_DIR: &str = "accounts";

/// Derives the log pseudonym of an account under one key, and remembers
/// which identifier each account name holds.
pub struct Pseudonymizer {
	key: hmac::Key,
	ids: RwLock<HashMap<String, AccountId>>,
}

impl Pseudonymizer {
	/// Build one from an explicit 32-byte key. Tests use this to avoid the
	/// filesystem.
	pub fn with_key(key: [u8; 32]) -> Self {
		Pseudonymizer {
			key: hmac::Key::new(hmac::HMAC_SHA256, &key),
			ids: RwLock::new(HashMap::new()),
		}
	}

	/// Load the per-server key from `data_dir`, generating and persisting a
	/// fresh `0600` key on first use, the same way the other data-directory
	/// keys are handled.
	pub fn open(data_dir: &Path) -> std::io::Result<Self> {
		let key = crate::storage::load_or_create_key_file(data_dir, KEY_FILE)?;
		Ok(Self::with_key(key))
	}

	/// The pseudonym of the account `name`: the one of its identifier when
	/// one is bound to the name ([`Self::of`]), else the legacy one
	/// ([`Self::legacy`]).
	pub fn account(&self, name: &str) -> String {
		let bound = self
			.ids
			.read()
			.unwrap_or_else(PoisonError::into_inner)
			.get(name)
			.copied();
		match bound {
			Some(id) => self.of(&id),
			None => self.legacy(name),
		}
	}

	/// The pseudonym of an account identifier: `acct-` plus 32 lowercase hex
	/// characters, from an HMAC of the identifier's 16 bytes.
	pub fn of(&self, id: &AccountId) -> String {
		self.shown(id.as_bytes(), ID_BYTES)
	}

	/// The pseudonym derived from a name: `acct-` plus 12 lowercase hex
	/// characters, from an HMAC of the name.
	pub fn legacy(&self, name: &str) -> String {
		self.shown(name.as_bytes(), LEGACY_BYTES)
	}

	fn shown(&self, data: &[u8], bytes: usize) -> String {
		let tag = hmac::sign(&self.key, data);
		let mut id = String::from(PREFIX);
		for byte in &tag.as_ref()[..bytes] {
			id.push_str(&format!("{byte:02x}"));
		}
		id
	}

	/// Replace what is known about names and identifiers with `ids`.
	pub fn load_ids(&self, ids: impl IntoIterator<Item = (String, AccountId)>) {
		*self.ids.write().unwrap_or_else(PoisonError::into_inner) = ids.into_iter().collect();
	}

	/// Record that the account `name` holds `id`.
	pub fn bind(&self, name: &str, id: AccountId) {
		self.ids
			.write()
			.unwrap_or_else(PoisonError::into_inner)
			.insert(name.to_string(), id);
	}

	/// Forget the identifier bound to `name`.
	pub fn unbind(&self, name: &str) {
		self.ids
			.write()
			.unwrap_or_else(PoisonError::into_inner)
			.remove(name);
	}

	/// `path` for a log line, with the account directory name (the component
	/// right after `accounts`) replaced by that account's pseudonym.
	pub fn path(&self, path: &Path) -> String {
		let mut shown = PathBuf::new();
		let mut after_accounts = false;
		for component in path.components() {
			match component {
				Component::Normal(part) if after_accounts => {
					shown.push(self.account(&part.to_string_lossy()));
				}
				other => shown.push(other.as_os_str()),
			}
			after_accounts = matches!(component, Component::Normal(part) if part == ACCOUNTS_DIR);
		}
		shown.display().to_string()
	}
}

/// The pseudonymizer of the process, once [`init`] has opened the key of the
/// data directory. It is set by `init` and by nothing else, so its presence
/// is what tells that the process is a real one (see [`enabled`]).
static PROCESS: OnceLock<Pseudonymizer> = OnceLock::new();
/// A pseudonymizer with a throwaway key, for a process that never opened the
/// key (library use, unit tests). It is only a fallback: [`init`] wins over
/// it whenever it runs, so a log line written before the key was opened does
/// not decide which key the process uses.
static FALLBACK: OnceLock<Pseudonymizer> = OnceLock::new();

/// Install the process-wide key from `data_dir`. Called once at startup by
/// `epistle serve` and by the account commands, before anything logs. A
/// second call keeps the first key.
pub fn init(data_dir: &Path) -> std::io::Result<()> {
	if PROCESS.get().is_none() {
		let pseudonymizer = Pseudonymizer::open(data_dir)?;
		let _ = PROCESS.set(pseudonymizer);
	}
	Ok(())
}

/// Whether [`init`] has opened the key of a data directory in this process.
/// Only then does a store publish the identifiers its accounts hold.
pub fn enabled() -> bool {
	PROCESS.get().is_some()
}

fn process() -> &'static Pseudonymizer {
	if let Some(installed) = PROCESS.get() {
		return installed;
	}
	let fallback = FALLBACK.get_or_init(|| {
		// Not initialised (library use, unit tests): an ephemeral key keeps
		// the name out of the logs, at the cost of a pseudonym that changes
		// with the process.
		let mut key = [0u8; 32];
		let _ = SystemRandom::new().fill(&mut key);
		Pseudonymizer::with_key(key)
	});
	// `init` may have run while the fallback was being built.
	PROCESS.get().unwrap_or(fallback)
}

/// Pseudonym of the account `name` under the process key: that of its
/// identifier when the process knows it, else the legacy one.
pub fn account(name: &str) -> String {
	process().account(name)
}

/// Pseudonym of an account identifier under the process key.
pub fn of(id: &AccountId) -> String {
	process().of(id)
}

/// Legacy pseudonym of a name under the process key, whatever identifier the
/// account holds. `find-log-id` uses it to read lines older releases wrote.
pub fn legacy(name: &str) -> String {
	process().legacy(name)
}

/// Replace the identifiers the process knows. A process whose key was not
/// opened with [`init`] keeps none: a call that only used a pseudonym, as
/// library use and unit tests do, never turns the publication on.
pub fn load_ids(ids: impl IntoIterator<Item = (String, AccountId)>) {
	if let Some(pseudonymizer) = PROCESS.get() {
		pseudonymizer.load_ids(ids);
	}
}

/// Record that `name` holds `id` (see [`load_ids`] for when this applies).
pub fn bind(name: &str, id: AccountId) {
	if let Some(pseudonymizer) = PROCESS.get() {
		pseudonymizer.bind(name, id);
	}
}

/// Forget the identifier of `name` (see [`load_ids`] for when this applies).
pub fn unbind(name: &str) {
	if let Some(pseudonymizer) = PROCESS.get() {
		pseudonymizer.unbind(name);
	}
}

/// `path` for a log line, account directory replaced by its pseudonym.
pub fn path(path: &Path) -> String {
	process().path(path)
}

#[cfg(test)]
mod tests;
