//! Default classes bound to accounts and credentials.
//!
//! `epistle account set <a> --default-class C` binds a class to an account;
//! `--class C` on `app-password add` and `api-key create` binds one to the
//! credential. A credential is named by the SHA-256 of its stored hash, not
//! by its label: a label that is reused for a new credential does not
//! inherit the class of the old one.
//!
//! The bindings live in `<data_dir>/class-bindings.json` (`0600`). The
//! server rereads the file when it changes; a file it cannot trust (not
//! owner-only, unreadable, malformed) keeps the last good bindings in force
//! and is reported.
//!
//! The identifier of an account at the time its class was bound is kept in
//! `<data_dir>/class-binding-ids.json` (module `ids`), a file of its own
//! because this one refuses fields it does not know. It is written beside
//! the name and read only to refuse a binding that belongs to a former
//! owner of the name.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

use super::MailClass;
use super::record::{sha256, to_hex};
use crate::directory_store::AccountId;

mod ids;
use ids::Ids;

const FILE: &str = "class-bindings.json";
/// The most bindings the file may hold.
pub const MAX_BINDINGS: usize = 100_000;

/// The bindings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bindings {
	/// Account name to its default class.
	#[serde(default)]
	pub accounts: BTreeMap<String, MailClass>,
	/// Credential key (see [`app_password_key`], [`api_key_key`]) to class.
	#[serde(default)]
	pub credentials: BTreeMap<String, MailClass>,
}

/// The key of an app password: the SHA-256 of its stored PHC hash.
pub fn app_password_key(phc_hash: &str) -> String {
	format!("app:{}", to_hex(&sha256(phc_hash.as_bytes())))
}

/// The key of an API key: its stored `sha256:<hex>` digest.
pub fn api_key_key(stored_hash: &str) -> String {
	format!("api:{stored_hash}")
}

/// The key of the API key whose token is `token`.
pub fn api_key_key_of_token(token: &str) -> String {
	api_key_key(&format!("sha256:{}", to_hex(&sha256(token.as_bytes()))))
}

fn path(data_dir: &Path) -> PathBuf {
	data_dir.join(FILE)
}

/// Read the bindings under `data_dir`: empty when there are none. A file
/// that is a link, not owned by this user, writable by others, too large
/// or malformed is refused.
pub fn load(data_dir: &Path) -> std::io::Result<Bindings> {
	use std::os::unix::fs::MetadataExt;
	let path = path(data_dir);
	let meta = match std::fs::symlink_metadata(&path) {
		Ok(meta) => meta,
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
			return Ok(Bindings::default());
		}
		Err(error) => return Err(error),
	};
	// SAFETY: geteuid has no preconditions and cannot fail.
	let me = unsafe { libc::geteuid() };
	// A server that starts as root reads what it wrote after dropping to the
	// service user, which owns the data directory.
	let folder = std::fs::metadata(data_dir)?.uid();
	if !meta.file_type().is_file()
		|| !crate::queue::warmup::state::trusted_owner(meta.uid(), me, Some(folder))
		|| meta.mode() & 0o022 != 0
	{
		return Err(std::io::Error::new(
			std::io::ErrorKind::PermissionDenied,
			"class bindings are writable by other users: refused",
		));
	}
	let bytes = super::checkpoint::read_bounded(&path, 16 * 1024 * 1024)?.unwrap_or_default();
	let bindings: Bindings = serde_json::from_slice(&bytes).map_err(|error| {
		std::io::Error::new(
			std::io::ErrorKind::InvalidData,
			crate::storage::unparsable::unparsable(
				&path.display().to_string(),
				crate::storage::unparsable::json_place(&error),
			),
		)
	})?;
	if bindings.accounts.len() + bindings.credentials.len() > MAX_BINDINGS {
		return Err(std::io::Error::new(
			std::io::ErrorKind::InvalidData,
			"too many class bindings",
		));
	}
	Ok(bindings)
}

/// Change the bindings under `data_dir` with `edit`, under an exclusive
/// lock so two CLI runs do not lose each other's change.
pub fn update(data_dir: &Path, edit: impl FnOnce(&mut Bindings)) -> std::io::Result<()> {
	update_with_ids(data_dir, |_| None, edit)
}

/// [`update`], recording beside every account binding that `edit` adds or
/// changes the identifier `resolve` gives for that account. A binding that
/// stays as it was keeps the identifier it has, and a binding that goes
/// takes its identifier with it. The identifiers are written after the
/// bindings, and a failure to write them is logged, not returned: the
/// binding is in force and is read by name, as it was before identifiers.
pub fn update_with_ids(
	data_dir: &Path,
	resolve: impl Fn(&str) -> Option<AccountId>,
	edit: impl FnOnce(&mut Bindings),
) -> std::io::Result<()> {
	let lock = crate::storage::lock::FileLock::acquire(&data_dir.join(".class-bindings.lock"))?;
	let before = load(data_dir)?;
	let mut bindings = before.clone();
	edit(&mut bindings);
	let bytes = serde_json::to_vec_pretty(&bindings).map_err(std::io::Error::other)?;
	crate::storage::write_secret(&path(data_dir), &bytes)?;
	// A file of identifiers that is there and cannot be used is left as it is:
	// writing it again from nothing would forget whose bindings they are.
	if let Some(mut recorded) = ids::load_checked(data_dir) {
		recorded.follow(&before, &bindings, resolve);
		if let Err(error) = ids::save(data_dir, &recorded) {
			tracing::warn!(%error, "cannot record the account identifiers of the class bindings");
		}
	}
	drop(lock);
	Ok(())
}

/// The bindings the server reads, reloaded when the file changes.
#[derive(Debug)]
pub struct BindingSet {
	data_dir: PathBuf,
	state: RwLock<Loaded>,
}

/// When the two files were last changed: the bindings, then the identifiers.
type Stamp = (Option<SystemTime>, Option<SystemTime>);

/// What the set holds and how current it is.
#[derive(Debug)]
struct Loaded {
	stamp: Stamp,
	bindings: Bindings,
	ids: Ids,
	error: Option<String>,
}

impl BindingSet {
	/// Load the bindings under `data_dir`. One that cannot be read refuses
	/// to start: there is no last good copy yet.
	pub fn open(data_dir: &Path) -> std::io::Result<Self> {
		let bindings = load(data_dir)?;
		Ok(BindingSet {
			data_dir: data_dir.to_path_buf(),
			state: RwLock::new(Loaded {
				stamp: stamp(data_dir),
				bindings,
				ids: ids::load(data_dir),
				error: None,
			}),
		})
	}

	fn refresh(&self) {
		let now = stamp(&self.data_dir);
		let stale = self
			.state
			.read()
			.map(|state| state.stamp != now)
			.unwrap_or(false);
		if !stale {
			return;
		}
		let loaded = load(&self.data_dir);
		let recorded = ids::load(&self.data_dir);
		if let Ok(mut state) = self.state.write() {
			state.stamp = now;
			state.ids = recorded;
			match loaded {
				Ok(bindings) => {
					state.bindings = bindings;
					state.error = None;
				}
				Err(error) => {
					tracing::warn!(%error, "class bindings unreadable; keeping the last good ones");
					state.error = Some(error.to_string());
				}
			}
		}
	}

	/// The default class of `account`. A binding made for an account that
	/// held another identifier than the one the server knows for the name
	/// now belongs to a former owner of the name, and is not read.
	pub fn account(&self, account: &str) -> Option<MailClass> {
		self.account_as(account, crate::log_id::id_of(account))
	}

	/// [`account`](Self::account) for an account whose identifier is
	/// `current`, `None` when it has none.
	fn account_as(&self, account: &str, current: Option<AccountId>) -> Option<MailClass> {
		self.refresh();
		let state = self.state.read().ok()?;
		let key = account.to_ascii_lowercase();
		let class = state.bindings.accounts.get(&key).copied()?;
		match state.ids.is_former_owner(&key, current) {
			true => None,
			false => Some(class),
		}
	}

	/// The class bound to the credential `key`.
	pub fn credential(&self, key: &str) -> Option<MailClass> {
		self.refresh();
		let state = self.state.read().ok()?;
		state.bindings.credentials.get(key).copied()
	}

	/// Why the file could not be reread, when it could not.
	pub fn error(&self) -> Option<String> {
		self.state.read().ok().and_then(|state| state.error.clone())
	}
}

fn stamp(data_dir: &Path) -> Stamp {
	let modified = |path: PathBuf| {
		std::fs::symlink_metadata(path)
			.and_then(|meta| meta.modified())
			.ok()
	};
	(modified(path(data_dir)), modified(data_dir.join(ids::FILE)))
}

#[cfg(test)]
mod tests;
