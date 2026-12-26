//! The directory of held submissions: `pending/` while the sender may still
//! cancel, `released/` for the short-lived record that one was handed on.
//!
//! A due message is claimed under the lock by renaming it into `inflight/`
//! before anything is handed on, so a cancel and a release cannot both win and
//! two releasers cannot hand on the same message. Once its local copies are
//! stored and its remote entry is staged it is moved to `handed/`, and only
//! then is that entry queued.
//!
//! A pending file is named `<due>-<id>.held`, where `<due>` is the release
//! time, or a later time once a hand-on has failed, so which entries are due
//! is read from names alone, without opening a message. A file is
//! sealed through [`MessageCrypto`] like the spool's, bound to the id, and
//! is written with the spool's guarantees: owner-only, synced, renamed into
//! place. Every change that races a cancel takes one `flock` on `lock`.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use uuid::Uuid;

use super::frame::Held;
use crate::directory_store::AccountId;
use crate::storage::MessageCrypto;
use crate::storage::lock::FileLock;
use crate::util::path_containment::contained_child;

mod handed;

/// How long the record of a released submission is kept: long enough to
/// answer "already sent" to a late cancel, short enough to hold no history.
pub const RELEASED_KEPT_SECS: u64 = 86_400;

/// How long an operation on the store waits for the lock on `undo/lock` held
/// by another process before it gives up with [`std::io::ErrorKind::TimedOut`].
const LOCK_WAIT: Duration = Duration::from_secs(30);

/// The pause between two attempts at the lock on `undo/lock`.
const LOCK_POLL: Duration = Duration::from_millis(50);

/// Who asks to cancel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Canceller<'a> {
	/// The account that submitted the message: it may cancel its own only.
	Account(&'a str),
	/// The operator at the command line, who may cancel any.
	Operator,
}

/// Why a cancellation did not happen.
#[derive(Debug, thiserror::Error)]
pub enum CancelError {
	/// There is no such held submission for this caller. The same answer
	/// for an id that never existed and one that belongs to another account.
	#[error("no such held submission")]
	NotFound,
	/// The submission was already handed on (or is being) and cannot be
	/// taken back.
	#[error("the message was already handed on and cannot be cancelled")]
	AlreadySent,
	/// The store could not be read or written.
	#[error("held submission store: {0}")]
	Io(#[from] std::io::Error),
}

/// What taking back the held submissions of one account found.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TakenBack {
	/// Pending submissions removed: nothing of them will be delivered.
	pub discarded: u32,
	/// Submissions the releaser had already claimed. A claim is the point
	/// past which a cancel is refused too ([`CancelError::AlreadySent`]):
	/// they are handed on, or being handed on, and are not counted as
	/// taken back.
	pub claimed: u32,
}

/// What a listing says about a held submission, never its content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pending {
	/// The submission id.
	pub id: Uuid,
	/// Epoch seconds from which it is due: its release time, or the time of
	/// its next attempt once a hand-on has failed.
	pub release_at: u64,
}

/// The held submissions under `<data_dir>/undo`.
#[derive(Debug, Clone)]
pub struct UndoStore {
	root: PathBuf,
	/// The data directory: the trusted root every rooted read starts from, above
	/// the store's own directory, which is walked and checked as part of the path.
	data_dir: PathBuf,
	crypto: MessageCrypto,
	/// How long an operation waits for the lock before it gives up.
	lock_wait: Duration,
}

#[derive(Clone, Copy)]
enum Dir {
	Pending,
	Inflight,
	Handed,
	Released,
	/// Beside the record of a released submission: the identifier of the
	/// account that made it, in a file of its own.
	Holder,
}

impl Dir {
	fn name(self) -> &'static str {
		match self {
			Self::Pending => "pending",
			Self::Inflight => "inflight",
			Self::Handed => "handed",
			Self::Released | Self::Holder => "released",
		}
	}

	fn ext(self) -> &'static str {
		match self {
			Self::Pending => "held",
			Self::Inflight | Self::Handed => "held",
			Self::Released => "done",
			Self::Holder => "id",
		}
	}
}

/// Make a removal durable: the directory that held the name is synced.
fn sync_dir(dir: &Path) -> std::io::Result<()> {
	#[cfg(unix)]
	return fs::File::open(dir)?.sync_all();
	#[cfg(not(unix))]
	{
		let _ = dir;
		Ok(())
	}
}

/// `<epoch>-<id>.<ext>` read back into its two numbers.
fn parse_name(name: &str, ext: &str) -> Option<(u64, Uuid)> {
	let stem = name.strip_suffix(ext)?.strip_suffix('.')?;
	let (epoch, id) = stem.split_once('-')?;
	Some((epoch.parse().ok()?, Uuid::parse_str(id).ok()?))
}

impl UndoStore {
	/// Open (creating if needed) the store under `data_dir`.
	pub fn open(data_dir: &Path, crypto: MessageCrypto) -> std::io::Result<Self> {
		let root = data_dir.join("undo");
		for dir in [Dir::Pending, Dir::Inflight, Dir::Released] {
			crate::storage::create_private_dir(data_dir, &root.join(dir.name()))?;
		}
		Ok(Self {
			root,
			data_dir: data_dir.to_path_buf(),
			crypto,
			lock_wait: LOCK_WAIT,
		})
	}

	/// The store under `data_dir` if one was ever created there, without
	/// creating it: `None` when nothing was ever held.
	pub fn open_existing(data_dir: &Path, crypto: MessageCrypto) -> std::io::Result<Option<Self>> {
		if !data_dir.join("undo").is_dir() {
			return Ok(None);
		}
		Self::open(data_dir, crypto).map(Some)
	}

	/// The same store, waiting for its lock for `wait` instead of the usual
	/// time.
	#[cfg(test)]
	pub(crate) fn with_lock_wait(mut self, wait: Duration) -> Self {
		self.lock_wait = wait;
		self
	}

	/// The lock file that serialises every change to the store.
	pub fn lock_path(&self) -> PathBuf {
		self.root.join("lock")
	}

	fn dir(&self, dir: Dir) -> PathBuf {
		self.root.join(dir.name())
	}

	/// The file of one held submission. The name is built from a number, an
	/// id and an extension only, and still goes through the containment check
	/// every join under the data dir uses, so it can only be a direct child of
	/// its directory.
	fn file(&self, dir: Dir, epoch: u64, id: Uuid) -> std::io::Result<PathBuf> {
		let name = format!("{epoch:020}-{id}.{}", dir.ext());
		contained_child(&self.dir(dir), &name)
	}

	/// Take the exclusive lock of the store, polling for it for at most the
	/// wait of this store. Another process that keeps it past that makes this
	/// fail with [`std::io::ErrorKind::TimedOut`] rather than block for ever.
	fn lock(&self) -> std::io::Result<FileLock> {
		let path = self.lock_path();
		let deadline = Instant::now() + self.lock_wait;
		loop {
			if let Some(guard) = FileLock::try_acquire(&path)? {
				return Ok(guard);
			}
			if Instant::now() >= deadline {
				return Err(std::io::Error::new(
					std::io::ErrorKind::TimedOut,
					"the held submission store is busy",
				));
			}
			std::thread::sleep(LOCK_POLL);
		}
	}

	/// The `(epoch, id)` of every file in `dir`, oldest first.
	fn names(&self, dir: Dir) -> std::io::Result<Vec<(u64, Uuid)>> {
		let mut found = Vec::new();
		let entries = match crate::util::fs_walk::rooted::read_dir(&self.data_dir, self.dir(dir)) {
			// `handed/` is made at its first use: a store an earlier version
			// wrote has none.
			Err(error)
				if matches!(dir, Dir::Handed) && error.kind() == std::io::ErrorKind::NotFound =>
			{
				return Ok(found);
			}
			other => other?,
		};
		for entry in entries {
			let entry = entry?;
			if let Some(parsed) = entry
				.file_name()
				.to_str()
				.and_then(|name| parse_name(name, dir.ext()))
			{
				found.push(parsed);
			}
		}
		found.sort();
		Ok(found)
	}

	fn seal(&self, id: Uuid, bytes: &[u8]) -> std::io::Result<Vec<u8>> {
		self.crypto.encode_with_aad(bytes, id.as_bytes())
	}

	fn open_bytes(&self, id: Uuid, stored: &[u8]) -> std::io::Result<Vec<u8>> {
		if !crate::storage::is_envelope(stored) {
			return Ok(stored.to_vec());
		}
		self.crypto
			.decode_with_aad(stored, id.as_bytes())
			.map_err(|error| std::io::Error::other(format!("held submission: {error}")))
	}

	/// Keep `held` until its release time. It is on disk, sealed, when this
	/// returns, so a crash from here on keeps it.
	pub fn hold(&self, held: &Held) -> std::io::Result<()> {
		let sealed = self.seal(held.id, &held.to_bytes()?)?;
		crate::storage::write_secret(&self.file(Dir::Pending, held.release_at, held.id)?, &sealed)
	}

	/// The held submission `id`, if it is still pending.
	fn load(&self, release_at: u64, id: Uuid) -> std::io::Result<Held> {
		self.load_in(Dir::Pending, release_at, id)
	}

	fn load_in(&self, dir: Dir, release_at: u64, id: Uuid) -> std::io::Result<Held> {
		let stored =
			crate::util::fs_walk::rooted::read(&self.data_dir, self.file(dir, release_at, id)?)?;
		Held::from_bytes(&self.open_bytes(id, &stored)?)
	}

	/// The ids of the submissions whose release time is `now` or before,
	/// the earliest first.
	pub fn due(&self, now: u64) -> std::io::Result<Vec<Pending>> {
		Ok(self
			.names(Dir::Pending)?
			.into_iter()
			.take_while(|(release_at, _)| *release_at <= now)
			.map(|(release_at, id)| Pending { id, release_at })
			.collect())
	}

	/// Every pending submission, with the account that made it, for the
	/// operator's listing. The content is never shown.
	pub fn pending(&self) -> std::io::Result<Vec<(Pending, String)>> {
		let mut found = Vec::new();
		for (release_at, id) in self.names(Dir::Pending)? {
			match self.load(release_at, id) {
				Ok(held) => found.push((Pending { id, release_at }, held.account)),
				Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
				Err(error) => return Err(error),
			}
		}
		Ok(found)
	}

	/// Claim one due submission for release: under the lock, move it from
	/// `pending/` to `inflight/` and read it. From then on a cancel is refused
	/// ([`CancelError::AlreadySent`]) and no other releaser can claim it.
	/// `None` when it is gone: cancelled, or claimed by another releaser.
	pub fn claim(&self, pending: &Pending) -> std::io::Result<Option<Held>> {
		let _guard = self.lock()?;
		let from = self.file(Dir::Pending, pending.release_at, pending.id)?;
		let to = self.file(Dir::Inflight, pending.release_at, pending.id)?;
		match fs::rename(&from, &to) {
			Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
			other => other?,
		}
		sync_dir(&self.dir(Dir::Pending))?;
		sync_dir(&self.dir(Dir::Inflight))?;
		self.load_in(Dir::Inflight, pending.release_at, pending.id)
			.map(Some)
	}

	/// Give a claimed submission back to `pending/` because the sink could
	/// not take all of it yet, due again at `due`. The claimed file is
	/// rewritten first, so the recipients already handed on and the failures
	/// so far are what the next attempt reads.
	pub fn requeue(&self, held: &Held, due: u64) -> std::io::Result<()> {
		let _guard = self.lock()?;
		let Some(at) = self.epoch_in(Dir::Inflight, held.id)? else {
			return Err(std::io::Error::new(
				std::io::ErrorKind::NotFound,
				"the claimed submission is gone",
			));
		};
		let from = self.file(Dir::Inflight, at, held.id)?;
		let sealed = self.seal(held.id, &held.to_bytes()?)?;
		crate::storage::write_secret(&from, &sealed)?;
		fs::rename(&from, self.file(Dir::Pending, due, held.id)?)?;
		sync_dir(&self.dir(Dir::Inflight))?;
		sync_dir(&self.dir(Dir::Pending))
	}

	/// The epoch the submission `id` is named with in `dir`.
	fn epoch_in(&self, dir: Dir, id: Uuid) -> std::io::Result<Option<u64>> {
		Ok(self
			.names(dir)?
			.into_iter()
			.find(|(_, found)| *found == id)
			.map(|(at, _)| at))
	}

	/// The account that made the pending submission `id` and when it is
	/// released, if it is pending.
	pub fn lookup(&self, id: Uuid) -> std::io::Result<Option<(String, u64)>> {
		let Some((release_at, _)) = self
			.names(Dir::Pending)?
			.into_iter()
			.find(|(_, found)| *found == id)
		else {
			return Ok(None);
		};
		match self.load(release_at, id) {
			Ok(held) => Ok(Some((held.account, held.release_at))),
			Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
			Err(error) => Err(error),
		}
	}

	/// The account that made `id`, which was released and is still recorded
	/// as such, with the identifier it held then. The identifier is `None`
	/// for a record an older release wrote, for an account that had none and
	/// for a file that does not hold one.
	pub fn released_holder(
		&self,
		id: Uuid,
	) -> std::io::Result<Option<(String, Option<AccountId>)>> {
		let Some(name) = self.read_released(Dir::Released, id)? else {
			return Ok(None);
		};
		let account =
			String::from_utf8(name).map_err(|error| std::io::Error::other(error.to_string()))?;
		let stored = self
			.read_released(Dir::Holder, id)?
			.and_then(|bytes| String::from_utf8(bytes).ok())
			.and_then(|text| text.parse().ok());
		Ok(Some((account, stored)))
	}

	/// The contents of the record of the released submission `id` in `dir`
	/// (the name or the identifier file), opened.
	fn read_released(&self, dir: Dir, id: Uuid) -> std::io::Result<Option<Vec<u8>>> {
		let Some((at, _)) = self.names(dir)?.into_iter().find(|(_, found)| *found == id) else {
			return Ok(None);
		};
		let stored = crate::util::fs_walk::rooted::read(&self.data_dir, self.file(dir, at, id)?)?;
		self.open_bytes(id, &stored).map(Some)
	}

	/// Take back every pending submission `account` made, under the lock
	/// that [`claim`](Self::claim) and [`cancel`](Self::cancel) take, so that
	/// each is either removed here and never claimed, or claimed first and
	/// reported as claimed. Used when the account is removed with its queue
	/// discarded: mail it entrusted to the server must not leave after it is
	/// gone. A file that cannot be read cannot be attributed to an account
	/// and is left alone.
	pub fn take_back_account(
		&self,
		account: &str,
		account_id: Option<AccountId>,
	) -> std::io::Result<TakenBack> {
		let _guard = self.lock()?;
		let mut taken = TakenBack::default();
		for (release_at, id) in self.names(Dir::Pending)? {
			if self.owned_by(Dir::Pending, (release_at, id), (account, account_id))? {
				fs::remove_file(self.file(Dir::Pending, release_at, id)?)?;
				taken.discarded += 1;
			}
		}
		sync_dir(&self.dir(Dir::Pending))?;
		taken.claimed = self
			.count_in(Dir::Inflight, (account, account_id))?
			.saturating_add(self.count_in(Dir::Handed, (account, account_id))?);
		Ok(taken)
	}

	/// How many submissions `account` has held, pending or claimed: what a
	/// removal that keeps the queue leaves behind.
	pub fn held_by(&self, account: &str, account_id: Option<AccountId>) -> std::io::Result<u32> {
		let _guard = self.lock()?;
		let holder = (account, account_id);
		Ok(self
			.count_in(Dir::Pending, holder)?
			.saturating_add(self.count_in(Dir::Inflight, holder)?)
			.saturating_add(self.count_in(Dir::Handed, holder)?))
	}

	fn count_in(&self, dir: Dir, holder: (&str, Option<AccountId>)) -> std::io::Result<u32> {
		let mut found = 0;
		for name in self.names(dir)? {
			if self.owned_by(dir, name, holder)? {
				found += 1;
			}
		}
		Ok(found)
	}

	/// Whether the held submission `(at, id)` in `dir` was made by the
	/// account `holder` names: the same name, and not an earlier account of
	/// that name, which is told apart when both carry an identifier. One that
	/// vanished, or cannot be opened, is no one's.
	fn owned_by(
		&self,
		dir: Dir,
		(at, id): (u64, Uuid),
		(account, account_id): (&str, Option<AccountId>),
	) -> std::io::Result<bool> {
		match self.load_in(dir, at, id) {
			Ok(held) => Ok(held.account == account
				&& crate::directory_store::same_owner(held.account_id, account_id)),
			Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
			Err(error) => {
				tracing::warn!(%id, %error, "a held submission cannot be read and was not attributed");
				Ok(false)
			}
		}
	}

	/// Take the submission back so that nothing of it is ever delivered.
	///
	/// Allowed only for the account that made it (or the operator), and only
	/// while `now` is before its release time. At or after it, or once it
	/// has been released, the answer is [`CancelError::AlreadySent`] for the
	/// account that made it and [`CancelError::NotFound`] for anyone else.
	pub fn cancel(&self, id: Uuid, by: Canceller<'_>, now: u64) -> Result<(), CancelError> {
		self.cancel_at(id, by, || now)
	}

	/// [`cancel`](Self::cancel) reading the clock once the lock is held, so a
	/// caller that waited for the lock is judged by the time it got it.
	pub fn cancel_now(&self, id: Uuid, by: Canceller<'_>) -> Result<(), CancelError> {
		// The wait for the lock hands the runtime worker over, as a request
		// that calls this from an async handler must not hold it.
		crate::util::blocking::may_block(|| {
			self.cancel_at(id, by, crate::storage::delivery_log::now_epoch)
		})
	}

	fn cancel_at(
		&self,
		id: Uuid,
		by: Canceller<'_>,
		now: impl FnOnce() -> u64,
	) -> Result<(), CancelError> {
		let _guard = self.lock()?;
		let now = now();
		// An account owns a submission it made under its name, and not one an
		// earlier account of that name made: when both carry an identifier
		// and they differ, the name has changed hands.
		let owns = |account: &str, stored: Option<AccountId>| match by {
			Canceller::Account(name) => {
				name == account
					&& crate::directory_store::same_owner(
						stored,
						crate::directory_store::current_id(name),
					)
			}
			Canceller::Operator => true,
		};
		if let Some((release_at, _)) = self
			.names(Dir::Pending)?
			.into_iter()
			.find(|(_, found)| *found == id)
		{
			let held = self.load(release_at, id)?;
			if !owns(&held.account, held.account_id) {
				return Err(CancelError::NotFound);
			}
			if now >= held.release_at {
				return Err(CancelError::AlreadySent);
			}
			fs::remove_file(self.file(Dir::Pending, release_at, id)?)?;
			sync_dir(&self.dir(Dir::Pending))?;
			return Ok(());
		}
		for dir in [Dir::Inflight, Dir::Handed] {
			if let Some(at) = self.epoch_in(dir, id)? {
				let held = self.load_in(dir, at, id)?;
				return Err(if owns(&held.account, held.account_id) {
					CancelError::AlreadySent
				} else {
					CancelError::NotFound
				});
			}
		}
		if let Some((account, stored)) = self.released_holder(id)?
			&& owns(&account, stored)
		{
			return Err(CancelError::AlreadySent);
		}
		Err(CancelError::NotFound)
	}

	/// Record that `held` was handed on and drop the pending file: a late
	/// cancel then says "already sent" instead of "not found".
	pub fn finish(&self, held: &Held, now: u64) -> std::io::Result<()> {
		let _guard = self.lock()?;
		// The identifier goes first: a record of the name with none beside it
		// is what an older release wrote, and reads as the name alone.
		if let Some(account_id) = held.account_id {
			let sealed = self.seal(held.id, account_id.to_string().as_bytes())?;
			crate::storage::write_secret(&self.file(Dir::Holder, now, held.id)?, &sealed)?;
		}
		let sealed = self.seal(held.id, held.account.as_bytes())?;
		crate::storage::write_secret(&self.file(Dir::Released, now, held.id)?, &sealed)?;
		let (dir, at) = match self.epoch_in(Dir::Handed, held.id)? {
			Some(at) => (Dir::Handed, Some(at)),
			None => (Dir::Inflight, self.epoch_in(Dir::Inflight, held.id)?),
		};
		if let Some(at) = at {
			fs::remove_file(self.file(dir, at, held.id)?)?;
		}
		sync_dir(&self.dir(dir))
	}

	/// Forget the records of submissions released more than
	/// [`RELEASED_KEPT_SECS`] ago.
	pub fn prune(&self, now: u64) -> std::io::Result<()> {
		for dir in [Dir::Released, Dir::Holder] {
			for (at, id) in self.names(dir)? {
				if now.saturating_sub(at) > RELEASED_KEPT_SECS {
					let _ = fs::remove_file(self.file(dir, at, id)?);
				}
			}
		}
		Ok(())
	}
}
