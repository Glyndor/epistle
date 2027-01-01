//! What this process has looked at since it started, and the records it could
//! not write.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};
use std::time::SystemTime;

use super::State;
use crate::directory_store::{AccountId, marker_id};
use crate::util::path_component::AccountName;

/// Who an account name belongs to, so that what is kept of one holder never
/// passes to another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holder {
	/// The identifier of the account.
	Id(AccountId),
	/// An account without one, told apart by its folder. The time of creation
	/// covers a new folder that is given the inode of a removed one.
	Folder {
		device: u64,
		inode: u64,
		created: Option<SystemTime>,
	},
}

/// The holder of `account`: `listed`, the identifier the directory holds for
/// the name, else the one marked in its folder, else the folder itself.
pub fn holder_of(data_dir: &Path, account: &str, listed: Option<AccountId>) -> Holder {
	match listed.or_else(|| marker_id(data_dir, account)) {
		Some(id) => Holder::Id(id),
		None => folder_of(data_dir, account),
	}
}

/// The folder of `account` as a holder.
fn folder_of(data_dir: &Path, account: &str) -> Holder {
	let folder = AccountName::new(account)
		.ok()
		.and_then(|name| name.root(data_dir).ok())
		.and_then(|root| std::fs::metadata(root).ok());
	let (device, inode) = folder.as_ref().map_or((0, 0), numbers);
	Holder::Folder {
		device,
		inode,
		created: folder.and_then(|folder| folder.created().ok()),
	}
}

impl Holder {
	/// The text a record on disk names this holder with.
	pub fn text(&self) -> String {
		match self {
			Holder::Id(id) => id.to_string(),
			Holder::Folder {
				device,
				inode,
				created,
			} => {
				let created = created
					.and_then(|time| time.duration_since(SystemTime::UNIX_EPOCH).ok())
					.map_or(0, |since| since.as_nanos());
				format!("folder {device} {inode} {created}")
			}
		}
	}

	/// Whether the record naming `kept` is one of this holder of `account`.
	/// One written before the account had an identifier names its folder, and
	/// stays its own while that folder is the same. The other way, an
	/// identifier that the account no longer has, cannot be matched, and nor
	/// can a folder that a restart finds on another device number: the record
	/// then counts as none, and an alarm less than an hour late can go out
	/// again.
	pub fn wrote(&self, kept: &str, data_dir: &Path, account: &str) -> bool {
		kept == self.text()
			|| matches!(self, Holder::Id(_)) && kept == folder_of(data_dir, account).text()
	}
}

#[cfg(unix)]
fn numbers(folder: &std::fs::Metadata) -> (u64, u64) {
	use std::os::unix::fs::MetadataExt;
	(folder.dev(), folder.ino())
}

/// A platform that does not report them tells folders apart by creation time.
#[cfg(not(unix))]
fn numbers(_folder: &std::fs::Metadata) -> (u64, u64) {
	(0, 0)
}

/// The holder seen of each account of each data directory.
type Seen = HashMap<(PathBuf, String), Holder>;

static SEEN: LazyLock<Mutex<Seen>> = LazyLock::new(Mutex::default);

/// The record of each account that could not be written, with its holder.
type Unwritten = HashMap<(PathBuf, String), (Holder, State)>;

static UNWRITTEN: LazyLock<Mutex<Unwritten>> = LazyLock::new(Mutex::default);

/// The record kept for `holder` of `account` since its last write failed.
pub fn unwritten(data_dir: &Path, account: &str, holder: Holder) -> Option<State> {
	let kept = UNWRITTEN.lock().ok()?;
	kept.get(&(data_dir.to_path_buf(), account.to_string()))
		.filter(|(of, _)| *of == holder)
		.map(|(_, state)| state.clone())
}

/// Keep `state`, which could not be written, until a write of it works.
pub fn keep_unwritten(data_dir: &Path, account: &str, holder: Holder, state: State) {
	if let Ok(mut kept) = UNWRITTEN.lock() {
		kept.insert(
			(data_dir.to_path_buf(), account.to_string()),
			(holder, state),
		);
	}
}

/// The record of `account` is on disk again.
pub fn written(data_dir: &Path, account: &str) {
	if let Ok(mut kept) = UNWRITTEN.lock() {
		kept.remove(&(data_dir.to_path_buf(), account.to_string()));
	}
}

/// Whether `account` is scanned for the first time since this process started,
/// or under a holder of the name not seen before.
pub fn first_scan(data_dir: &Path, account: &str, holder: Holder) -> bool {
	SEEN.lock()
		.map(|mut seen| {
			seen.insert((data_dir.to_path_buf(), account.to_string()), holder) != Some(holder)
		})
		.unwrap_or(false)
}

/// Forget the accounts of `data_dir` that are no longer in it.
pub fn forget_removed(data_dir: &Path) {
	let there = |(dir, account): &(PathBuf, String)| {
		dir != data_dir || data_dir.join("accounts").join(account).is_dir()
	};
	if let Ok(mut seen) = SEEN.lock() {
		seen.retain(|key, _| there(key));
	}
	if let Ok(mut kept) = UNWRITTEN.lock() {
		kept.retain(|key, _| there(key));
	}
}
