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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{OnceLock, PoisonError, RwLock};

use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};

use crate::directory_store::AccountId;
use crate::util::account_rule::has_uuid_shape;
use crate::util::path_component::{BY_ID, is_container};

mod known;
pub use known::id_of;
#[cfg(test)]
pub(crate) use known::set_for_tests;

/// File under the data directory that holds the 32-byte pseudonym key.
const KEY_FILE: &str = "log-pseudonym.key";
/// Prefix that marks a string as a log pseudonym.
const PREFIX: &str = "acct-";
/// What a line names instead of an account when the key could not be opened.
const UNAVAILABLE: &str = "unavailable";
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
	/// The key of the data directory, once it is there.
	key: OnceLock<hmac::Key>,
	/// What is used until then.
	spare: hmac::Key,
	/// Where [`Self::create`] makes the key, for a command that found none.
	create_in: Option<PathBuf>,
	/// Set when the key could not be opened or made.
	unread: AtomicBool,
	ids: RwLock<HashMap<String, AccountId>>,
}

impl Pseudonymizer {
	/// Build one from an explicit 32-byte key. Tests use this to avoid the
	/// filesystem.
	pub fn with_key(key: [u8; 32]) -> Self {
		let spare = hmac::Key::new(hmac::HMAC_SHA256, &key);
		Pseudonymizer {
			key: OnceLock::new(),
			spare,
			create_in: None,
			unread: AtomicBool::new(false),
			ids: RwLock::new(HashMap::new()),
		}
	}

	/// Load the per-server key from `data_dir`, generating and persisting a
	/// fresh `0600` key on first use, the same way the other data-directory
	/// keys are handled.
	pub fn open(data_dir: &Path) -> std::io::Result<Self> {
		Ok(Self::with_key(key_under_lock(data_dir)?))
	}

	/// For a data directory that has no key yet: nothing is written there
	/// until [`Self::create`].
	fn without_key(data_dir: &Path) -> Self {
		let mut pseudonymizer = Self::with_key(random_key());
		pseudonymizer.create_in = Some(data_dir.to_path_buf());
		pseudonymizer
	}

	/// For a data directory whose key cannot be opened: no account is named
	/// until [`Self::create`] reads it.
	fn unreadable(data_dir: &Path) -> Self {
		let pseudonymizer = Self::without_key(data_dir);
		pseudonymizer.unread.store(true, Ordering::Relaxed);
		pseudonymizer
	}

	/// What a command uses: the key of `data_dir` when it is there, else one
	/// left to be made. A wait for the lock of the key that ends leaves the
	/// command naming no account, with a warning, and it goes on.
	fn for_command(data_dir: &Path) -> std::io::Result<Self> {
		if !data_dir.join(KEY_FILE).try_exists()? {
			return Ok(Self::without_key(data_dir));
		}
		match Self::open(data_dir) {
			Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {
				tracing::warn!(%error, "the log pseudonym key is locked; going on without it");
				Ok(Self::unreadable(data_dir))
			}
			opened => opened,
		}
	}

	/// [`Self::for_command`], and on any failure a pseudonymizer that names no
	/// account, with the error for a command that stops on it.
	fn for_command_or_unreadable(data_dir: &Path) -> (Self, std::io::Result<()>) {
		match Self::for_command(data_dir) {
			Ok(pseudonymizer) => (pseudonymizer, Ok(())),
			Err(error) => {
				tracing::warn!(
					%error,
					"cannot open the log pseudonym key; lines name the account \"unavailable\""
				);
				(Self::unreadable(data_dir), Err(error))
			}
		}
	}

	/// Make the key [`Self::without_key`] left out. On failure no account is
	/// named.
	fn create(&self) -> std::io::Result<()> {
		let Some(data_dir) = &self.create_in else {
			return Ok(());
		};
		if self.key.get().is_some() {
			return Ok(());
		}
		// A pseudonym of the spare key would name nobody once the key of the
		// data directory can be read.
		let key =
			key_under_lock(data_dir).inspect_err(|_| self.unread.store(true, Ordering::Relaxed))?;
		let _ = self.key.set(hmac::Key::new(hmac::HMAC_SHA256, &key));
		Ok(())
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

	/// The pseudonym of the account whose directory is called `folder`: its
	/// name, or the identifier a name is bound to.
	fn folder(&self, folder: &str) -> String {
		if has_uuid_shape(folder) {
			let bound = self
				.ids
				.read()
				.unwrap_or_else(PoisonError::into_inner)
				.values()
				.find(|id| id.to_string() == folder)
				.copied();
			if let Some(id) = bound {
				return self.of(&id);
			}
		}
		self.account(folder)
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
		if self.key.get().is_none() && self.unread.load(Ordering::Relaxed) {
			return UNAVAILABLE.to_string();
		}
		let tag = hmac::sign(self.key.get().unwrap_or(&self.spare), data);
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
		let mut components = path.components().peekable();
		while let Some(component) = components.next() {
			// `accounts/by-id/<identifier>`: the account is the component
			// after the marked container, which stays as it is. Without the
			// mark, `by-id` is an account called that way and is hidden.
			let by_id = after_accounts
				&& matches!(component, Component::Normal(part) if part == BY_ID)
				&& components.peek().is_some()
				&& is_container(&shown, BY_ID);
			match component {
				Component::Normal(part) if after_accounts && !by_id => {
					shown.push(self.folder(&part.to_string_lossy()));
				}
				other => shown.push(other.as_os_str()),
			}
			after_accounts =
				by_id || matches!(component, Component::Normal(part) if part == ACCOUNTS_DIR);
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

/// Install the process-wide key from `data_dir`, creating it if it is not
/// there. Called once at startup by `epistle serve`, before anything logs, and
/// by a command that prints pseudonyms. A second call keeps the first key; after
/// [`init_for_command`] found none, it is made here.
pub fn init(data_dir: &Path) -> std::io::Result<()> {
	if let Some(installed) = PROCESS.get() {
		return installed.create();
	}
	let opened = Pseudonymizer::open(data_dir);
	// Unit tests share this process, and each one's data directory is deleted
	// when it ends: the process key must not be tied to whichever installed
	// first. The directory is still opened, so its error is returned as before.
	#[cfg(test)]
	let opened = opened.map(|_| Pseudonymizer::with_key(random_key()));
	let _ = PROCESS.set(opened?);
	Ok(())
}

/// [`init`] for a command whose output is not a pseudonym: an existing key is
/// loaded, a missing one is made only when the command writes an audit line
/// (see [`account`]), so that a backup leaves the data directory as it was.
pub fn init_for_command(data_dir: &Path) -> std::io::Result<()> {
	if PROCESS.get().is_some() {
		return Ok(());
	}
	let (pseudonymizer, opened) = Pseudonymizer::for_command_or_unreadable(data_dir);
	// As in `init`: a unit test process keeps a key that is not tied to the
	// directory, whatever the directory's key is.
	#[cfg(test)]
	let pseudonymizer = {
		drop(pseudonymizer);
		Pseudonymizer::with_key(random_key())
	};
	let _ = PROCESS.set(pseudonymizer);
	opened
}

/// Whether [`init`] has opened the key of a data directory in this process.
/// Only then does a store publish the identifiers its accounts hold.
pub fn enabled() -> bool {
	PROCESS.get().is_some()
}

/// The key of `data_dir`, made if it is not there, under a lock the processes
/// share, so that two of them that find none end with the same one.
fn key_under_lock(data_dir: &Path) -> std::io::Result<[u8; 32]> {
	use crate::storage::lock::{FileLock, LOCK_WAIT, create_private};
	std::fs::create_dir_all(data_dir)?;
	let lock = data_dir.join(format!(".{KEY_FILE}.lock"));
	create_private(&lock)?;
	let _held = FileLock::acquire_within(&lock, LOCK_WAIT)?;
	crate::storage::load_or_create_key_file(data_dir, KEY_FILE)
}

fn random_key() -> [u8; 32] {
	let mut key = [0u8; 32];
	let _ = SystemRandom::new().fill(&mut key);
	key
}

fn process() -> &'static Pseudonymizer {
	if let Some(installed) = PROCESS.get() {
		return installed;
	}
	let fallback = FALLBACK.get_or_init(|| {
		// Not initialised (library use, unit tests): an ephemeral key keeps
		// the name out of the logs, at the cost of a pseudonym that changes
		// with the process.
		Pseudonymizer::with_key(random_key())
	});
	// `init` may have run while the fallback was being built.
	PROCESS.get().unwrap_or(fallback)
}

/// Pseudonym of the account `name` under the process key: that of its
/// identifier when the process knows it, else the legacy one.
pub fn account(name: &str) -> String {
	for_writing().account(name)
}

/// The pseudonymizer of the process, with its key made when the process keeps
/// audit lines.
fn for_writing() -> &'static Pseudonymizer {
	let pseudonymizer = process();
	// A process that keeps audit lines is about to write one under this.
	if crate::storage::audit_log::installed()
		&& let Err(error) = pseudonymizer.create()
	{
		tracing::warn!(
			%error,
			"cannot read or create the log pseudonym key; lines name the account \"unavailable\""
		);
	}
	pseudonymizer
}

/// Pseudonym of an account identifier under the process key.
pub fn of(id: &AccountId) -> String {
	for_writing().of(id)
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
