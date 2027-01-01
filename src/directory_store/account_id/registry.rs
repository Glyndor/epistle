//! `<data_dir>/account-ids.toml`: the identifier each account holds, and the
//! tombstones of the ones that were retired. The accounts of the SQL and LDAP
//! directories have a sibling file of the same shape,
//! `<data_dir>/account-ids-external.toml`, so that a release that does not know
//! them never meets a source it cannot read.
//!
//! The form follows the container mark: `accounts/by-id/.by-id` present means
//! the held form (accounts under `[[holder]]`, which an older release refuses),
//! absent means the old one. See `layout/held/mod.rs`.
//!
//! Writers hold the lock of `accounts.toml`, so the registry needs no lock
//! of its own and the order of locks does not change. SQL writers read an
//! atomic snapshot without that lock. Each write uses a staging file and a
//! rename, so a reader sees the old file or the new one. A staging file left
//! by a crash is never read.

use std::collections::HashSet;
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use super::AccountId;
use crate::util::path_component::{BY_ID, CONTAINER_MARK};

/// The file name under the data directory.
const FILE: &str = "account-ids.toml";

/// The value of the `account` key of the held form. It is a string where
/// an older release expects a list, so that release refuses the whole file
/// and assigns no identifier.
const HELD_NOTE: &str = "These accounts are listed under [[holder]], because their folders moved to accounts/by-id. An older release must not start here before epistle stack rollback has run.";

/// The two forms the file is written in. Every release reads both. The held
/// form follows the container mark of `accounts/by-id`: an older release
/// refuses it while the folders are there, so it cannot give them away.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Form {
	/// Accounts under `[[account]]`.
	Old,
	/// Accounts under `[[holder]]`, with a string under `account`.
	Held,
}

/// The sibling file of the accounts that an external directory lists.
pub(super) const EXTERNAL_FILE: &str = "account-ids-external.toml";

/// Where an account is declared.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Source {
	/// Made through the API or the CLI and kept in `accounts.toml`.
	Dynamic,
	/// Declared in `mail.toml`.
	Static,
	/// Listed by the SQL directory.
	Sql,
	/// Listed by the LDAP directory.
	Ldap,
}

/// An account that holds an identifier now.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Entry {
	pub(super) id: AccountId,
	pub(super) name: String,
	pub(super) source: Source,
	pub(super) created_at: String,
}

/// An identifier that was retired and is never given again.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Tombstone {
	pub(super) id: AccountId,
	pub(super) name: String,
	pub(super) deleted_at: String,
}

/// The parsed registry.
#[derive(Debug, Default)]
pub(super) struct Registry {
	pub(super) accounts: Vec<Entry>,
	pub(super) tombstones: Vec<Tombstone>,
}

/// What the file says under each key, before the two forms are told apart.
#[derive(Deserialize)]
struct Read {
	#[serde(default)]
	account: Option<Listed>,
	#[serde(default)]
	holder: Option<Vec<Entry>>,
	#[serde(default)]
	tombstone: Vec<Tombstone>,
}

/// The value of `account`: the list of the old form, or the note of the held.
#[derive(Deserialize)]
#[serde(untagged)]
enum Listed {
	List(Vec<Entry>),
	Note(String),
}

/// The old form, as every release writes it.
#[derive(Serialize)]
struct OldForm<'a> {
	#[serde(rename = "account", skip_serializing_if = "is_empty")]
	accounts: &'a [Entry],
	#[serde(rename = "tombstone", skip_serializing_if = "is_empty")]
	tombstones: &'a [Tombstone],
}

/// The held form: the same accounts under `[[holder]]`.
#[derive(Serialize)]
struct HeldForm<'a> {
	account: &'static str,
	#[serde(skip_serializing_if = "is_empty")]
	holder: &'a [Entry],
	#[serde(skip_serializing_if = "is_empty")]
	tombstone: &'a [Tombstone],
}

fn is_empty<T>(list: &&[T]) -> bool {
	list.is_empty()
}

/// The registry's path under `data_dir`.
pub(super) fn path(data_dir: &Path) -> PathBuf {
	data_dir.join(FILE)
}

/// The path of the registry of the external directories under `data_dir`.
pub(super) fn external_path(data_dir: &Path) -> PathBuf {
	data_dir.join(EXTERNAL_FILE)
}

/// The current time as the registry writes it: RFC 3339, UTC.
pub(super) fn now() -> String {
	let secs = SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.map_or(0, |elapsed| elapsed.as_secs());
	crate::clock::rfc3339(secs)
}

/// The form the registry at `path` is written in: held while the account
/// folders are under `accounts/by-id`, that is while that directory carries
/// its container mark. The mark is the only test, so a registry written
/// before the first folder exists is already held, and removing the last
/// account does not open the old form again. An error while looking is
/// returned, never taken for the old form.
pub(super) fn form_for(path: &Path) -> io::Result<Form> {
	let Some(data_dir) = path.parent() else {
		return Err(io::Error::new(
			ErrorKind::InvalidInput,
			"the registry has no data directory",
		));
	};
	let mark = data_dir.join("accounts").join(BY_ID).join(CONTAINER_MARK);
	match fs::symlink_metadata(mark) {
		Ok(meta) if meta.is_file() => Ok(Form::Held),
		Ok(_) => Ok(Form::Old),
		Err(error) if error.kind() == ErrorKind::NotFound => Ok(Form::Old),
		Err(error) => Err(error),
	}
}

impl Registry {
	/// Read the registry at `path`. A file that is not there is an empty
	/// registry; one that cannot be understood is an error, because
	/// treating it as empty would hand out identifiers that were retired.
	pub(super) fn load(path: &Path) -> io::Result<Self> {
		Ok(Self::read(path)?.unwrap_or_default())
	}

	/// Read the registry at `path`, or `None` when the file is not there. One
	/// that cannot be understood is an error.
	///
	/// The parser's message is not carried: it quotes the offending line, and
	/// this file holds account names, which must not reach a log.
	pub(super) fn read(path: &Path) -> io::Result<Option<Self>> {
		match fs::read_to_string(path) {
			Ok(text) => Self::parse(&text).map(Some).ok_or_else(|| {
				let file = path.file_name().and_then(|name| name.to_str());
				io::Error::new(
					ErrorKind::InvalidData,
					format!(
						"{} cannot be parsed; repair or remove it",
						file.unwrap_or(FILE)
					),
				)
			}),
			Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
			Err(error) => Err(error),
		}
	}

	/// The registry of `text` in either form, or `None` when it is neither.
	/// The held form is a `[[holder]]` list whose `account` is the note the
	/// writer puts there, and nothing else: any other string under `account`
	/// is neither form. A `[[account]]` list next to a `[[holder]]` list is
	/// neither too.
	pub(super) fn parse(text: &str) -> Option<Self> {
		let read: Read = toml::from_str(text).ok()?;
		let accounts = match (read.account, read.holder) {
			(Some(Listed::List(list)), None) => list,
			(Some(Listed::List(_)), Some(_)) => return None,
			(Some(Listed::Note(note)), held) if note == HELD_NOTE => held.unwrap_or_default(),
			(Some(Listed::Note(_)), _) => return None,
			(None, held) => held.unwrap_or_default(),
		};
		Some(Self {
			accounts,
			tombstones: read.tombstone,
		})
	}

	/// The text of the registry in `form`.
	pub(super) fn render(&self, form: Form) -> io::Result<String> {
		let text = match form {
			Form::Old => toml::to_string_pretty(&OldForm {
				accounts: &self.accounts,
				tombstones: &self.tombstones,
			}),
			Form::Held => toml::to_string_pretty(&HeldForm {
				account: HELD_NOTE,
				holder: &self.accounts,
				tombstone: &self.tombstones,
			}),
		};
		text.map_err(|error| io::Error::new(ErrorKind::InvalidData, error.to_string()))
	}

	/// Write the registry to `path` in the form the folders call for, atomically,
	/// readable by its owner alone.
	pub(super) fn save(&self, path: &Path) -> io::Result<()> {
		self.save_as(path, form_for(path)?)
	}

	/// Write the registry to `path` in `form`, atomically, readable by its owner
	/// alone.
	pub(super) fn save_as(&self, path: &Path, form: Form) -> io::Result<()> {
		let text = self.render(form)?;
		crate::storage::write_secret(path, text.as_bytes())
	}

	/// Whether `id` was retired.
	pub(super) fn is_tombstoned(&self, id: AccountId) -> bool {
		self.tombstones.iter().any(|stone| stone.id == id)
	}

	/// The entry of the account `name` from `source`, unless its identifier
	/// was retired: a retired identifier is never valid, whatever else says
	/// it is.
	pub(super) fn live(&self, source: Source, name: &str) -> Option<&Entry> {
		self.accounts.iter().find(|entry| {
			entry.source == source && entry.name == name && !self.is_tombstoned(entry.id)
		})
	}

	/// Record that the account `name` from `source` holds `id`.
	pub(super) fn insert(&mut self, id: AccountId, name: &str, source: Source, now: &str) {
		self.accounts.push(Entry {
			id,
			name: name.to_string(),
			source,
			created_at: now.to_string(),
		});
	}

	/// Retire `id`: drop its entry and keep a tombstone, once.
	pub(super) fn retire(&mut self, id: AccountId, name: &str, now: &str) {
		self.accounts.retain(|entry| entry.id != id);
		if !self.is_tombstoned(id) {
			self.tombstones.push(Tombstone {
				id,
				name: name.to_string(),
				deleted_at: now.to_string(),
			});
		}
	}

	/// Retire `id`, seen in a copy that belongs to the account `name` from
	/// `source`, unless the registry lists it for another account: a copy
	/// that holds somebody else's identifier must not retire it.
	pub(super) fn retire_owned(&mut self, source: Source, name: &str, id: AccountId, now: &str) {
		let elsewhere = self
			.accounts
			.iter()
			.any(|entry| entry.id == id && (entry.source != source || entry.name != name));
		if !elsewhere {
			self.retire(id, name, now);
		}
	}

	/// Retire every identifier the account `name` from `source` holds, and
	/// say which they were.
	pub(super) fn retire_name(&mut self, source: Source, name: &str, now: &str) -> Vec<AccountId> {
		let held: Vec<AccountId> = self
			.accounts
			.iter()
			.filter(|entry| entry.source == source && entry.name == name)
			.map(|entry| entry.id)
			.collect();
		for id in &held {
			self.retire(*id, name, now);
		}
		held
	}

	/// Drop the second entry of an identifier that is listed twice.
	pub(super) fn dedupe(&mut self) {
		let mut seen = HashSet::new();
		self.accounts.retain(|entry| seen.insert(entry.id));
	}

	/// Retire every entry whose identifier is not in `keep`, and say how
	/// many there were: the account it named is gone or holds another
	/// identifier now.
	pub(super) fn retire_unlisted(&mut self, keep: &HashSet<AccountId>, now: &str) -> usize {
		let gone: Vec<(AccountId, String)> = self
			.accounts
			.iter()
			.filter(|entry| !keep.contains(&entry.id))
			.map(|entry| (entry.id, entry.name.clone()))
			.collect();
		for (id, name) in &gone {
			self.retire(*id, name, now);
		}
		gone.len()
	}
}
