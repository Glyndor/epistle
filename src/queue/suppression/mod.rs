//! Outbound suppression list: recipients that hard-bounced (a permanent 5xx)
//! are recorded so the server stops sending to them, protecting the sending
//! IP's reputation. Backed by one marker file per address under
//! `<data_dir>/suppression/`, named by the SHA-256 of the lowercased address so
//! the filename is always safe.
//!
//! Suppression is tracked at two scopes: a **global** list (shared by every
//! sender) and a **per-account** list keyed by the sending account, under
//! `suppression/accounts/<sha256(account)>/`, so one account's bounces do not
//! have to suppress another's — and an operator can see which recipients
//! bounced for a given account. A recipient is skipped when suppressed at
//! either scope.
//!
//! Each per-account folder has a `<digest>.account-id` file beside it (outside
//! it, so it is never listed as an entry) with the identifier of the account it
//! was made for (`AccountId`), written the first time the account has one and a
//! marker is added to an empty folder. A folder whose file names another
//! identifier belongs to a previous owner of the name: a write or the removal
//! of the account moves it to `suppression/orphans/` instead of using or
//! clearing it as the account's own, and a read of the account's lists sees it
//! as empty. Reads are still by name. Writes and the removal of the account
//! take the lock of the folder (see `owner`). The list an automatic bounce
//! writes is named by the sender's address and belongs to the address, so it
//! is not tagged and no change of holder sets it aside.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

mod auto;
mod owner;

use crate::directory_store::account_folder;

pub use auto::{Origin, Rules};

/// Mode of a marker file, as the spool's files: owner read and write.
#[cfg(unix)]
const FILE_MODE: u32 = 0o600;

/// Mode of the marker directories, as the spool's: owner only.
#[cfg(unix)]
const DIR_MODE: u32 = 0o700;

/// A filesystem-backed set of suppressed recipient addresses.
pub struct SuppressionList {
	dir: PathBuf,
	/// The data directory: the trusted root every rooted read starts from, above
	/// the store's own directory, which is walked and checked as part of the path.
	data_dir: PathBuf,
}

/// SHA-256 hex of the stored form of a value (see
/// [`crate::util::address::normalize`]), safe as a filename.
fn digest_name(value: &str) -> String {
	let stored = crate::util::address::normalize(value);
	let digest = ring::digest::digest(&ring::digest::SHA256, stored.as_bytes());
	digest.as_ref().iter().fold(String::new(), |mut acc, byte| {
		use std::fmt::Write;
		let _ = write!(acc, "{byte:02x}");
		acc
	})
}

impl SuppressionList {
	/// Open (creating if needed) the suppression list under `data_dir`.
	pub fn open(data_dir: &Path) -> std::io::Result<Self> {
		let dir = data_dir.join("suppression");
		make_dir(&dir)?;
		Ok(Self {
			dir,
			data_dir: data_dir.to_path_buf(),
		})
	}

	/// The marker path for an address in the global list.
	fn path(&self, address: &str) -> PathBuf {
		self.dir.join(digest_name(address))
	}

	/// The directory holding one account's per-account suppression markers.
	fn account_dir(&self, account: &str) -> PathBuf {
		self.dir.join("accounts").join(digest_name(account))
	}

	/// Make the folder of `account` its own: set aside the folder of a previous
	/// owner of the name and tag the folder with the account's identifier. The
	/// folder must exist and the caller holds its lock.
	fn claim(&self, account: &str) -> std::io::Result<()> {
		account_folder::claim(
			&self.data_dir,
			&self.orphans(),
			&self.account_dir(account),
			account,
		)
	}

	/// Add an address to the global suppression list (idempotent). The marker
	/// stores the address so it can be listed back.
	pub fn suppress(&self, address: &str) {
		let _ = write_marker(
			&self.path(address),
			crate::util::address::normalize(address),
		);
	}

	/// Add an address to the global list, recording when (epoch seconds) and
	/// why: the remote reply that proved the address bad.
	pub fn suppress_because(&self, address: &str, reason: &str, now: u64) {
		let _ = write_marker(&self.path(address), marker(address, reason, now));
	}

	/// [`SuppressionList::suppress_because`] that reports a marker it could
	/// not write, for a caller that must not claim an entry it did not record.
	pub fn try_suppress_because(
		&self,
		address: &str,
		reason: &str,
		now: u64,
	) -> std::io::Result<()> {
		write_marker(&self.path(address), marker(address, reason, now))
	}

	pub(crate) fn try_suppress_because_once(
		&self,
		address: &str,
		reason: &str,
		now: u64,
	) -> std::io::Result<bool> {
		write_marker_once(
			&self.path(address),
			&self.dir.join(".tmp"),
			marker(address, reason, now),
		)
	}

	/// The global entry for `address`, if it is suppressed.
	pub fn entry(&self, address: &str) -> Option<Suppressed> {
		fs::read_to_string(self.path(address))
			.ok()
			.as_deref()
			.and_then(parse_marker)
	}

	/// Every globally suppressed address with its date and reason, sorted.
	pub fn entries(&self) -> Vec<Suppressed> {
		read_entries(&self.data_dir, &self.dir)
	}

	/// Whether an address is suppressed globally.
	pub fn is_suppressed(&self, address: &str) -> bool {
		self.path(address).exists()
	}

	/// Remove an address from the global suppression list (idempotent). Returns
	/// whether the address was listed.
	pub fn remove(&self, address: &str) -> std::io::Result<bool> {
		remove_marker_reporting(&self.path(address))
	}

	/// Every globally suppressed address, sorted.
	pub fn list(&self) -> Vec<String> {
		read_addresses(&self.data_dir, &self.dir)
	}

	/// Suppress an address for one sending account only (idempotent).
	pub fn suppress_for(&self, account: &str, address: &str) {
		if let Some((_lock, dir)) = self.folder_or_warn(account) {
			let _ = write_marker(
				&dir.join(digest_name(address)),
				crate::util::address::normalize(address),
			);
		}
	}

	/// Suppress an address for one sending account, recording when and why.
	pub fn suppress_for_because(&self, account: &str, address: &str, reason: &str, now: u64) {
		if let Some((_lock, dir)) = self.folder_or_warn(account) {
			let _ = write_marker(
				&dir.join(digest_name(address)),
				marker(address, reason, now),
			);
		}
	}

	/// [`SuppressionList::suppress_for_because`] that reports what it could
	/// not write.
	pub fn try_suppress_for_because(
		&self,
		account: &str,
		address: &str,
		reason: &str,
		now: u64,
	) -> std::io::Result<()> {
		let (_lock, dir) = self.folder_for_write(account)?;
		write_marker(
			&dir.join(digest_name(address)),
			marker(address, reason, now),
		)
	}

	pub(crate) fn try_suppress_for_because_once(
		&self,
		account: &str,
		address: &str,
		reason: &str,
		now: u64,
	) -> std::io::Result<bool> {
		let (_lock, dir) = self.folder_for_write(account)?;
		write_marker_once(
			&dir.join(digest_name(address)),
			&self.dir.join(".tmp"),
			marker(address, reason, now),
		)
	}

	/// The entry for `address` in `account`'s list, if it is suppressed there.
	pub fn entry_for(&self, account: &str, address: &str) -> Option<Suppressed> {
		if !self.readable(account) {
			return None;
		}
		fs::read_to_string(self.account_dir(account).join(digest_name(address)))
			.ok()
			.as_deref()
			.and_then(parse_marker)
	}

	/// Every address suppressed for `account` with its date and reason, sorted.
	pub fn entries_for(&self, account: &str) -> Vec<Suppressed> {
		if !self.readable(account) {
			return Vec::new();
		}
		read_entries(&self.data_dir, &self.account_dir(account))
	}

	/// Whether an address is suppressed for a specific account.
	pub fn is_suppressed_for(&self, account: &str, address: &str) -> bool {
		self.readable(account)
			&& self
				.account_dir(account)
				.join(digest_name(address))
				.exists()
	}

	/// Remove an address from an account's suppression list (idempotent).
	/// Returns whether the address was listed for the account.
	pub fn remove_for(&self, account: &str, address: &str) -> std::io::Result<bool> {
		let dir = self.account_dir(account);
		if !dir.is_dir() {
			return Ok(false);
		}
		let _lock = self.lock_folder(&dir)?;
		// A folder a previous owner left is read as empty: there is nothing
		// of the account's to remove from it.
		if !account_folder::owns(&self.data_dir, &dir, account)? {
			return Ok(false);
		}
		remove_marker_reporting(&dir.join(digest_name(address)))
	}

	/// Drop every per-account suppression entry for `account`
	/// (case-insensitive). Returns the number removed. Idempotent: a
	/// missing account directory returns `Ok(0)`. The directory itself is
	/// also removed when it becomes empty, so a freshly re-created account
	/// never inherits a previous owner's suppression file under that path.
	/// Used by [`crate::directory_store::removal::remove_account`] to clear
	/// the account's whole footprint in one pass.
	pub fn remove_all_for(&self, account: &str) -> std::io::Result<u32> {
		let dir = self.account_dir(account);
		let _lock = self.lock_folder(&dir)?;
		// The bounce counts of the account go with it, and their tag.
		let pending = self.dir.join("pending").join(digest_name(account));
		let _ = fs::remove_dir_all(&pending);
		let _ = account_folder::forget(&pending);
		// A folder of a previous owner is not this account's to clear: it is
		// kept, set aside, for the operator.
		if account_folder::archive_if_foreign(&self.data_dir, &self.orphans(), &dir, account)? {
			return Ok(0);
		}
		let entries = match std::fs::read_dir(&dir) {
			Ok(entries) => entries,
			Err(error) if error.kind() == ErrorKind::NotFound => {
				account_folder::forget(&dir)?;
				return Ok(0);
			}
			Err(error) => return Err(error),
		};
		let mut removed = 0u32;
		for entry in entries.flatten() {
			// Skip the directory's own non-address bookkeeping if any is
			// ever written; today read_addresses only returns true address
			// markers, but `remove_dir_all` on the account_dir already
			// handles the empty case. We only count address markers here.
			match std::fs::remove_file(entry.path()) {
				Ok(()) => removed += 1,
				Err(error) if error.kind() == ErrorKind::NotFound => {}
				Err(error) => return Err(error),
			}
		}
		// The account is going: its tag goes with its folder, after the entries,
		// so a failure above leaves the folder with its tag.
		account_folder::forget(&dir)?;
		// Best effort: drop the empty parent dir so a recreated account
		// starts clean. An `Err(NotFound)` is fine (already gone); other
		// errors surface so the operator knows.
		match std::fs::remove_dir(&dir) {
			Ok(()) => {}
			Err(error) if error.kind() == ErrorKind::NotFound => {}
			Err(error) => return Err(error),
		}
		Ok(removed)
	}

	/// Every address suppressed for a specific account, sorted.
	pub fn list_for(&self, account: &str) -> Vec<String> {
		if !self.readable(account) {
			return Vec::new();
		}
		read_addresses(&self.data_dir, &self.account_dir(account))
	}
}

/// Create `dir` and the parents it lacks at mode 0700, whatever the umask,
/// like the rest of the spool: the markers name recipients that bounced.
fn make_dir(dir: &Path) -> std::io::Result<()> {
	let mut builder = fs::DirBuilder::new();
	builder.recursive(true);
	#[cfg(unix)]
	std::os::unix::fs::DirBuilderExt::mode(&mut builder, DIR_MODE);
	builder.create(dir)
}

/// Write a marker, atomically and at mode 0600 whatever the umask: the bytes
/// go to a staging file that replaces the marker in one rename, so a reader
/// sees the old content or the new one, never an empty file in between. The
/// directory of `path` must exist.
fn write_marker(path: &Path, content: impl AsRef<[u8]>) -> std::io::Result<()> {
	// The marker is replaced in one rename so a reader never sees it empty, but
	// a link that someone put there is refused, not replaced.
	if fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink()) {
		return Err(std::io::Error::other(
			"the suppression marker is a link; it is not replaced",
		));
	}
	crate::storage::write_secret(path, content.as_ref())
}

fn write_marker_once(
	path: &Path,
	temp_dir: &Path,
	content: impl AsRef<[u8]>,
) -> std::io::Result<bool> {
	use std::fmt::Write as _;
	use std::io::Write as _;
	make_dir(temp_dir)?;
	let random = ring::rand::generate::<[u8; 16]>(&ring::rand::SystemRandom::new())
		.map_err(|_| std::io::Error::other("cannot generate a suppression marker name"))?
		.expose();
	let mut name = String::from("marker-");
	for byte in random {
		let _ = write!(name, "{byte:02x}");
	}
	let temp_path = temp_dir.join(name);
	let mut options = fs::OpenOptions::new();
	options.write(true).create_new(true);
	#[cfg(unix)]
	std::os::unix::fs::OpenOptionsExt::mode(&mut options, FILE_MODE);
	let mut file = options.open(&temp_path)?;
	if let Err(error) = file
		.write_all(content.as_ref())
		.and_then(|_| file.sync_all())
	{
		let _ = fs::remove_file(&temp_path);
		return Err(error);
	}
	drop(file);
	match fs::hard_link(&temp_path, path) {
		Ok(()) => {
			let _ = fs::remove_file(&temp_path);
			Ok(true)
		}
		Err(error) if error.kind() == ErrorKind::AlreadyExists => {
			let _ = fs::remove_file(&temp_path);
			if valid_marker(path) {
				Ok(false)
			} else {
				Err(std::io::Error::new(
					ErrorKind::InvalidData,
					"the suppression marker is not a readable entry",
				))
			}
		}
		Err(error) => {
			let _ = fs::remove_file(&temp_path);
			Err(error)
		}
	}
}

fn valid_marker(path: &Path) -> bool {
	fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_file())
		&& fs::read_to_string(path)
			.ok()
			.as_deref()
			.and_then(parse_marker)
			.is_some()
}

/// Remove a marker file, treating "not found" as success.
fn remove_marker(path: &Path) -> std::io::Result<()> {
	remove_marker_reporting(path).map(|_| ())
}

/// Remove the marker at `path`, reporting whether there was one to remove.
fn remove_marker_reporting(path: &Path) -> std::io::Result<bool> {
	match fs::remove_file(path) {
		Ok(()) => Ok(true),
		Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
		Err(error) => Err(error),
	}
}

/// One suppressed address, with when and why when that was recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Suppressed {
	/// The suppressed address (lowercased).
	pub address: String,
	/// Epoch seconds it was suppressed at, when recorded.
	pub since: Option<u64>,
	/// Why: the remote reply that proved the address bad, when recorded.
	pub reason: Option<String>,
	/// Whether a bounce put it there. An entry added by hand is not
	/// automatic, never ends, and a bounce never replaces it.
	pub automatic: bool,
	/// Epoch seconds the entry stops blocking at, for an automatic one the
	/// operator gave a lifetime. `None` is for ever.
	pub until: Option<u64>,
}

/// The content of a marker: the address on the first line, then the epoch
/// and the reason (control characters flattened) separated by a tab. A
/// marker holding only the address, as `suppress` and older releases
/// write it, is still valid.
fn marker(address: &str, reason: &str, now: u64) -> String {
	let reason: String = reason
		.chars()
		.map(|c| if c.is_control() { ' ' } else { c })
		.take(512)
		.collect();
	format!(
		"{}\n{now}\t{}\n",
		address.to_ascii_lowercase(),
		reason.trim()
	)
}

/// Parse a marker written by [`marker`] or by `suppress`.
fn parse_marker(content: &str) -> Option<Suppressed> {
	let mut lines = content.lines();
	let address = lines.next()?.trim().to_string();
	if address.is_empty() {
		return None;
	}
	let (since, reason) = match lines.next().and_then(|line| line.split_once('\t')) {
		Some((since, reason)) => (since.trim().parse().ok(), Some(reason.trim().to_string())),
		None => (None, None),
	};
	// A third line `auto<TAB>until` says a bounce wrote the entry. A release
	// that does not know it stops at the second line and reads the same entry.
	let auto = lines.next().and_then(|line| line.strip_prefix("auto\t"));
	Some(Suppressed {
		address,
		since,
		reason: reason.filter(|reason| !reason.is_empty()),
		automatic: auto.is_some(),
		until: auto
			.and_then(|until| until.trim().parse::<u64>().ok())
			.filter(|until| *until > 0),
	})
}

/// Read every marker (a regular file) in a directory, sorted by address.
/// The `accounts/` subdirectory is skipped because it is not a regular file.
fn read_entries(root: &Path, dir: &Path) -> Vec<Suppressed> {
	let mut found = Vec::new();
	if let Ok(entries) = crate::util::fs_walk::rooted::read_dir(root, dir) {
		for entry in entries.flatten() {
			if !entry.file_type().is_ok_and(|kind| kind.is_file()) {
				continue;
			}
			if let Some(parsed) = fs::read_to_string(entry.path())
				.ok()
				.as_deref()
				.and_then(parse_marker)
			{
				found.push(parsed);
			}
		}
	}
	found.sort_by(|a, b| a.address.cmp(&b.address));
	found
}

/// Every address in a directory's markers, sorted.
fn read_addresses(root: &Path, dir: &Path) -> Vec<String> {
	read_entries(root, dir)
		.into_iter()
		.map(|entry| entry.address)
		.collect()
}

#[cfg(test)]
mod tests;
