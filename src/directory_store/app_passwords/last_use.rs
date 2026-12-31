//! When each app password was last used, from which address and on which
//! protocol.
//!
//! Kept in a file of its own beside `app_passwords.toml`, so that a sign-in
//! never rewrites the credentials; losing it loses history only. A sign-in
//! only hands the record to a writer thread, which writes at most once an hour
//! for each credential and protocol. A record goes when its credential does:
//! with the revocation, or at the next write or start when that one could not
//! reach this file. A rotation keeps it: the credential names the number it
//! had before, and the record moves to the new one.
//! The address is personal data: it is shown to the owner of the account and
//! to the administrator, and written to no log.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex, PoisonError};

use serde::{Deserialize, Serialize};

use super::{AppPassword, AppPasswordStore};
use crate::config::Protocol;
use crate::directory_store::sign_ins::queue::Queue;
use crate::storage::locked::{EditError, edit, lock_path};

/// The file under the data directory.
const FILE: &str = "app_password_use.json";

/// The shortest time between two writes for one credential and protocol.
pub const WRITE_EVERY_SECS: u64 = 60 * 60;

/// How long without a sign-in makes an app password unused.
pub const UNUSED_AFTER_SECS: u64 = 180 * 24 * 60 * 60;

/// The most of the file that is read, and so the most that is written. It
/// holds one record per credential.
const MAX_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// The most sign-ins that wait for the writer; more are not recorded.
const QUEUE: usize = 256;

/// The most credentials and protocols remembered as handed to the writer.
const MAX_HANDED: usize = 16 * 1024;

/// The last sign-in an app password opened.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastUse {
	/// Epoch seconds.
	pub at: u64,
	/// The client address, when the listener knew it.
	#[serde(default)]
	pub ip: Option<IpAddr>,
	/// The protocol signed in on.
	pub protocol: Protocol,
}

/// One credential's record. The account, the label, the time it was made and
/// the credential's number name it; a rename keeps the number, and a rotation
/// gives another and notes the one before. A record without one is named by the other three.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Record {
	account: String,
	label: String,
	#[serde(default)]
	created_at: Option<u64>,
	/// Absent in a record written before it was kept.
	#[serde(default)]
	number: Option<u64>,
	#[serde(flatten)]
	used: LastUse,
}

impl Record {
	/// Whether this is the record of `app`, under its number or the one it
	/// was rotated from.
	fn is_of(&self, app: &AppPassword) -> bool {
		self.label == app.label
			&& self.created_at == app.created_at
			&& self.number.is_none_or(|own| {
				own == app.current_number() || (app.rotated_from != 0 && own == app.rotated_from)
			})
	}
}

/// The records as the file holds them.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Uses {
	/// When the first record was written.
	#[serde(default)]
	since: Option<u64>,
	#[serde(default)]
	records: Vec<Record>,
}

impl Uses {
	/// The records under `data_dir`. A missing file holds none; a file that
	/// cannot be read or understood is an error.
	pub fn load(data_dir: &Path) -> std::io::Result<Self> {
		let file = match std::fs::File::open(data_dir.join(FILE)) {
			Ok(file) => file,
			Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
				return Ok(Uses::default());
			}
			Err(error) => return Err(error),
		};
		let mut text = String::new();
		file.take(MAX_FILE_BYTES).read_to_string(&mut text)?;
		parse(&text)
	}

	/// The last use of the app password `app` of `account`.
	pub fn of(&self, account: &str, app: &AppPassword) -> Option<&LastUse> {
		self.records
			.iter()
			.filter(|record| record.account.eq_ignore_ascii_case(account) && record.is_of(app))
			.map(|record| &record.used)
			.max_by_key(|used| used.at)
	}

	/// Whether `app` of `account` has opened nothing for
	/// [`UNUSED_AFTER_SECS`] at `now`. One with no use on record counts from
	/// the later of its making and the first record: nothing is known of
	/// before the history began.
	pub fn unused(&self, account: &str, app: &AppPassword, now: u64) -> bool {
		self.of(account, app)
			.map(|used| used.at)
			.or(app.created_at.max(self.since))
			.is_some_and(|at| now.saturating_sub(at) >= UNUSED_AFTER_SECS)
	}
}

/// What a listing adds to an app password.
#[derive(Debug, Default, Clone, Serialize)]
pub struct Details {
	/// The protocols it is limited to; `None` for all of the account's.
	pub protocols: Option<Vec<Protocol>>,
	/// Epoch seconds it was made at, when recorded.
	pub created_at: Option<u64>,
	/// The last sign-in it opened, when one is recorded.
	pub last_used: Option<LastUse>,
}

impl Details {
	/// The details of `app`, an app password of `account`.
	pub fn of(account: &str, app: &AppPassword, uses: &Uses) -> Self {
		Details {
			protocols: app.protocols.clone(),
			created_at: app.created_at,
			last_used: uses.of(account, app).cloned(),
		}
	}
}

/// What is kept per credential and protocol: the time the credential was made,
/// its number, and the time it was last handed to the writer.
type Handed = HashMap<(String, String, Protocol), (Option<u64>, u64, u64)>;

/// Takes the sign-ins of app passwords and writes them away from the sign-in.
#[derive(Debug)]
pub struct UseRecorder {
	data_dir: PathBuf,
	/// When each credential and protocol was last handed to the writer.
	handed: Arc<Mutex<Handed>>,
	writer: Queue<Sent>,
}

/// A record on its way to the writer, with what the recorder remembers, from
/// which the writer drops the credentials that are gone.
type Sent = (Record, Arc<Mutex<Handed>>);

impl UseRecorder {
	/// A recorder over `data_dir`, which first drops the records of the
	/// credentials that are gone. Its thread starts with the first record.
	pub fn new(data_dir: &Path) -> Self {
		sweep(data_dir);
		UseRecorder {
			data_dir: data_dir.to_path_buf(),
			handed: Arc::default(),
			writer: Queue::default(),
		}
	}

	/// Note that `app` of `account` opened `protocol` from `ip`. Never waits
	/// for a file and never fails.
	pub fn note(&self, account: &str, app: &AppPassword, ip: Option<IpAddr>, protocol: Protocol) {
		let now = crate::storage::delivery_log::now_epoch();
		self.note_at(account, app, ip, protocol, now);
	}

	/// [`Self::note`] with the clock given.
	fn note_at(
		&self,
		account: &str,
		app: &AppPassword,
		ip: Option<IpAddr>,
		protocol: Protocol,
		now: u64,
	) {
		let account = account.to_ascii_lowercase();
		let key = (account.clone(), app.label.clone(), protocol);
		let number = app.current_number();
		let mut handed = self.handed.lock().unwrap_or_else(PoisonError::into_inner);
		// A time later than the clock says the clock went back: record again.
		if handed.get(&key).is_some_and(|(made, numbered, at)| {
			(*made, *numbered) == (app.created_at, number)
				&& (*at..at.saturating_add(WRITE_EVERY_SECS)).contains(&now)
		}) {
			return;
		}
		let record = Record {
			account,
			label: app.label.clone(),
			created_at: app.created_at,
			number: Some(number),
			used: LastUse {
				at: now,
				ip,
				protocol,
			},
		};
		let sent = (record, Arc::clone(&self.handed));
		if self
			.writer
			.push(sent, "app-password-use", QUEUE, &self.data_dir, drain)
		{
			remember(&mut handed, key, (app.created_at, number, now));
		}
	}

	/// Wait until everything handed to the writer is on disk.
	#[cfg(test)]
	pub(crate) fn flush(&self) {
		self.writer.flush();
	}
}

/// Remember that `key` was handed to the writer, in at most [`MAX_HANDED`]
/// entries: those that no longer hold a write back go first, then the oldest.
fn remember(handed: &mut Handed, key: (String, String, Protocol), value: (Option<u64>, u64, u64)) {
	let now = value.2;
	if handed.len() >= MAX_HANDED && !handed.contains_key(&key) {
		handed.retain(|_, (_, _, at)| now.saturating_sub(*at) < WRITE_EVERY_SECS);
		if handed.len() >= MAX_HANDED {
			let oldest = handed.iter().min_by_key(|(_, (_, _, at))| *at);
			if let Some(oldest) = oldest.map(|(key, _)| key.clone()) {
				handed.remove(&oldest);
			}
		}
	}
	handed.insert(key, value);
}

/// Forget what was handed to the writer for credentials `entries` does not
/// hold.
fn forget(handed: &Mutex<Handed>, entries: &[(String, AppPassword)]) {
	let held: HashSet<_> = entries
		.iter()
		.map(|(owner, app)| {
			let number = app.current_number();
			(owner.as_str(), app.label.as_str(), app.created_at, number)
		})
		.collect();
	let mut handed = handed.lock().unwrap_or_else(PoisonError::into_inner);
	handed.retain(|(account, label, _), (made, number, _)| {
		held.contains(&(account.as_str(), label.as_str(), *made, *number))
	});
}

/// The writer: put each record that arrives in the file.
fn drain(data_dir: PathBuf, receiver: Receiver<Sent>) {
	let mut failed = false;
	for (record, handed) in receiver {
		match write(&data_dir, record) {
			Ok(Some(entries)) => forget(&handed, &entries),
			Ok(None) => {}
			Err(error) if !failed => {
				failed = true;
				tracing::warn!(%error, "cannot record the last use of an app password; sign-ins are not affected");
			}
			Err(_) => {}
		}
	}
}

/// The records `text` holds.
fn parse(text: &str) -> std::io::Result<Uses> {
	serde_json::from_str(text)
		.map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
}

/// What the writer goes on from: text that is not the records is an empty
/// history.
fn history(text: &str) -> Uses {
	parse(text).unwrap_or_else(|error| {
		tracing::warn!(%error, "the last use of app passwords cannot be read; starting it again");
		Uses::default()
	})
}

/// Rewrite the file at `path` under its lock; `change` answering `false`
/// writes nothing.
fn rewrite(path: &Path, change: impl FnOnce(&mut Uses) -> bool) -> std::io::Result<()> {
	let written = edit(
		path,
		|text| Ok(history(text)),
		|uses| fitted(uses, MAX_FILE_BYTES),
		Uses::default,
		|uses| if change(uses) { Ok(()) } else { Err(()) },
	);
	match written {
		Ok(_) | Err(EditError::Mutate(())) => Ok(()),
		Err(EditError::Io(error)) => Err(error),
	}
}

/// The text of `uses`, at most `cap` bytes: the oldest records are left out
/// until it fits, so that what is written can be read back. A record that is
/// missing reads as not known.
fn fitted(uses: &Uses, cap: u64) -> std::io::Result<String> {
	let text = serde_json::to_string(uses)?;
	if text.len() as u64 <= cap {
		return Ok(text);
	}
	let mut newest: Vec<&Record> = uses.records.iter().collect();
	newest.sort_by_key(|record| Reverse(record.used.at));
	let mut kept = Uses {
		since: uses.since,
		records: Vec::new(),
	};
	let mut length = serde_json::to_string(&kept)?.len() as u64;
	for record in newest {
		let comma = u64::from(!kept.records.is_empty());
		length += serde_json::to_string(record)?.len() as u64 + comma;
		if length > cap {
			break;
		}
		kept.records.push(record.clone());
	}
	tracing::warn!(
		dropped = uses.records.len() - kept.records.len(),
		"the history of app password use is full; its oldest records are dropped"
	);
	Ok(serde_json::to_string(&kept)?)
}

/// Put `seen` in place of its credential's record, unless the credential is
/// gone, and drop the records of every credential that is. The credentials are
/// read under this file's lock, so a removal that is under way either is seen
/// here or drops the record after this write. They are answered, when they
/// could be read.
fn write(data_dir: &Path, seen: Record) -> std::io::Result<Option<Vec<(String, AppPassword)>>> {
	let mut read = None;
	rewrite(&data_dir.join(FILE), |uses| {
		let Ok(store) = AppPasswordStore::open(data_dir) else {
			return false;
		};
		let entries = read.insert(store.entries().collect::<Vec<_>>());
		let dropped = drop_gone(&mut uses.records, entries);
		let Some(label) = present_label(store.for_account(&seen.account), &seen) else {
			return dropped;
		};
		let seen = Record { label, ..seen };
		uses.since.get_or_insert(seen.used.at);
		match uses
			.records
			.iter()
			.position(|record| record.account == seen.account && record.label == seen.label)
		{
			Some(index) => {
				let record = &mut uses.records[index];
				// The same credential's newer use is kept; a record that was
				// queued later but is older is dropped, not merged. A time
				// later than the clock is not newer: the clock went back.
				let now = crate::storage::delivery_log::now_epoch();
				if record.label == seen.label
					&& record.created_at == seen.created_at
					&& (record.number.is_none() || record.number == seen.number)
					&& record.used.at > seen.used.at
					&& record.used.at <= now
				{
					return dropped;
				}
				*record = seen;
			}
			None => uses.records.push(seen),
		}
		true
	})?;
	Ok(read)
}

/// The label the credential of `seen` has now, or `None` when it is gone. The
/// number follows the credential through a rename; the time it was made does
/// not identify it, as two can be made in one second.
fn present_label(apps: &[AppPassword], seen: &Record) -> Option<String> {
	let number = seen.number?;
	apps.iter()
		.find(|app| app.current_number() == number)
		.map(|app| app.label.clone())
}

/// Apply `change` to the records when there are any. A failure is logged and
/// leaves the change to the credentials in place.
fn update(data_dir: &Path, change: impl FnOnce(&mut Uses) -> bool) {
	let path = data_dir.join(FILE);
	// The writer takes the lock before it reads the credentials, so with
	// neither file there nothing can be about to record one of them.
	if !path.exists() && !lock_path(&path).exists() {
		return;
	}
	if let Err(error) = rewrite(&path, change) {
		tracing::warn!(%error, "cannot update the last use of app passwords");
	}
}

/// Drop the records of every credential `entries` no longer holds.
pub(super) fn settle(data_dir: &Path, entries: &[(String, AppPassword)]) {
	update(data_dir, |uses| drop_gone(&mut uses.records, entries));
}

/// [`settle`] against the credentials on disk, read under this file's lock.
/// Credentials that cannot be read drop nothing.
fn sweep(data_dir: &Path) {
	update(data_dir, |uses| {
		AppPasswordStore::open(data_dir).is_ok_and(|store| {
			let entries: Vec<_> = store.entries().collect();
			drop_gone(&mut uses.records, &entries)
		})
	});
}

/// [`retain_held`] over the credentials of `entries`.
fn drop_gone(records: &mut Vec<Record>, entries: &[(String, AppPassword)]) -> bool {
	let held = entries.iter().map(|(owner, app)| Held {
		account: owner,
		label: &app.label,
		created_at: app.created_at,
		number: app.current_number(),
		rotated_from: app.rotated_from,
	});
	retain_held(records, held)
}

/// What names one credential that is held, to a record.
struct Held<'a> {
	account: &'a str,
	label: &'a str,
	created_at: Option<u64>,
	number: u64,
	/// The number before the last rotation; 0 when never rotated.
	rotated_from: u64,
}

/// Keep the records that one of `held` names. A record whose credential is held
/// under another label or number, its rename or rotation not yet carried here,
/// takes them. `true` when any record went or changed. `held` is read once.
fn retain_held<'a>(records: &mut Vec<Record>, held: impl Iterator<Item = Held<'a>>) -> bool {
	let mut labelled = HashSet::new();
	let mut numbered = HashSet::new();
	let mut current = HashMap::new();
	for one in held {
		let (account, made) = (one.account, one.created_at);
		labelled.insert((account, one.label, made));
		numbered.insert((account, one.label, made, one.number));
		current.insert((account, made, one.number), (one.label, one.number));
		if one.rotated_from != 0 {
			current.insert((account, made, one.rotated_from), (one.label, one.number));
		}
	}
	let before = records.len();
	let mut carried = Vec::new();
	records.retain_mut(|record| {
		let account = record.account.as_str();
		let label = record.label.as_str();
		let Some(number) = record.number else {
			return labelled.contains(&(account, label, record.created_at));
		};
		if numbered.contains(&(account, label, record.created_at, number)) {
			return true;
		}
		let Some((label, number)) = current.get(&(account, record.created_at, number)) else {
			return false;
		};
		record.label = label.to_string();
		record.number = Some(*number);
		carried.push((record.account.clone(), record.label.clone()));
		true
	});
	for (account, label) in &carried {
		join(records, account, label);
	}
	records.len() != before || !carried.is_empty()
}

/// Keep the newest of the records `account` holds under `label` for each
/// credential: the writer may have recorded the new label before the old
/// record was carried to it.
fn join(records: &mut Vec<Record>, account: &str, label: &str) {
	records.sort_by_key(|record| Reverse(record.used.at));
	let mut made = HashSet::new();
	records.retain(|record| {
		record.account != account
			|| record.label != label
			|| made.insert((record.created_at, record.number))
	});
}

#[cfg(test)]
mod tests;
