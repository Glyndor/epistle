//! Mailbox quota as mail delivery sees it: the bytes an account stores,
//! measured exactly as IMAP QUOTA reports them (archived messages
//! included), against the account's quota, else its domain's, else the
//! server default.
//!
//! SMTP refuses a recipient whose mailbox is already full at `RCPT TO`
//! (`452 4.2.2`, that recipient only). A message that would push an
//! account over its quota is caught at the end of DATA, once its size is
//! known; SMTP has no per-recipient reply there (that is LMTP), so when
//! other recipients can take it the message is accepted for them and the
//! sender gets a DSN for the full mailbox, and only when every recipient
//! is full is the whole message refused, with the same temporary
//! `452 4.2.2` as at `RCPT TO`: a full mailbox is never a permanent
//! failure (RFC 3463), so the sender retries. The API refuses
//! the request instead.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use super::address::Address;
use super::directory::{Directory, Resolution};
use super::reply::Reply;
use crate::storage::MessageCrypto;

/// The reply for a recipient whose mailbox is full: `452 4.2.2`, which has
/// the sender retry until room is made, or `552 5.2.2` for an operator who
/// made a full mailbox a permanent failure. Used at `RCPT TO`, at the end of
/// DATA and for a delivery the store refuses, so the stages always agree.
pub fn full_reply(how: crate::config::MailboxFull) -> Reply {
	match how {
		crate::config::MailboxFull::Temporary => Reply::single(452, "4.2.2 mailbox full"),
		crate::config::MailboxFull::Permanent => Reply::single(552, "5.2.2 mailbox full"),
	}
}

/// The quota in force for `account`: its own, else its domain's, else
/// `default` (the server's `quota_bytes`, 5 GiB when unset). A quota of 0
/// at any of these levels means no limit: `None`. IMAP QUOTA, JMAP
/// `Quota/get`, and every delivery path read the quota through here.
pub fn limit_for(directory: &Directory, account: &str, default: u64) -> Option<u64> {
	match directory.quota_for(account).unwrap_or(default) {
		0 => None,
		bytes => Some(bytes),
	}
}

/// How many bytes an account stores.
pub type UsageProbe = Arc<dyn Fn(&str) -> u64 + Send + Sync>;

type DeliveryLocks = Mutex<HashMap<String, Weak<Mutex<()>>>>;
type StoreLocks = Mutex<HashMap<PathBuf, Arc<DeliveryLocks>>>;

/// Listeners using the same mail store share quota admission locks. The
/// map of a store is kept for the life of the process: a lock a caller
/// released must be the same lock the next caller takes, whether that
/// caller is the delivery path or one of the paths that stores a message
/// or a blob on the account's behalf.
static ON_DISK_LOCKS: OnceLock<StoreLocks> = OnceLock::new();

/// The admission locks of the mail store rooted at `data_dir`. Every path
/// that writes into that store takes its per-account locks from here, so
/// a quota check and the write it guards cannot interleave with another
/// path's.
pub(crate) fn delivery_lock_for(data_dir: &Path, account: &str) -> Arc<Mutex<()>> {
	account_lock(&store_locks(data_dir), account)
}

/// The admission-lock map of the mail store rooted at `data_dir`.
fn store_locks(data_dir: &Path) -> Arc<DeliveryLocks> {
	store_entry(&ON_DISK_LOCKS, data_dir)
}

/// The entry of the mail store rooted at `data_dir` in `stores`, made the
/// first time the store is seen. Every mail store of the process keeps its
/// entry for the life of the process.
fn store_entry<T: Default>(
	stores: &OnceLock<Mutex<HashMap<PathBuf, Arc<T>>>>,
	data_dir: &Path,
) -> Arc<T> {
	let root = data_dir
		.canonicalize()
		.unwrap_or_else(|_| data_dir.to_path_buf());
	let mut stores = stores
		.get_or_init(|| Mutex::new(HashMap::new()))
		.lock()
		.unwrap_or_else(|e| e.into_inner());
	Arc::clone(stores.entry(root).or_default())
}

/// The lock of one account in `locks`. The caller must hold the returned
/// handle for as long as it holds the lock: the map only keeps a weak
/// reference to it, so a handle nobody holds is dropped and the next
/// caller gets a lock of its own.
fn account_lock(locks: &DeliveryLocks, account: &str) -> Arc<Mutex<()>> {
	let mut locks = locks.lock().unwrap_or_else(|e| e.into_inner());
	locks.retain(|_, lock| lock.strong_count() > 0);
	let entry = locks.entry(account.to_string()).or_default();
	let lock = entry.upgrade().unwrap_or_else(|| Arc::new(Mutex::new(())));
	*entry = Arc::downgrade(&lock);
	lock
}

/// Bytes reserved per account by writers that passed the quota check and
/// have not stored their bytes yet.
type Reservations = Mutex<HashMap<String, u64>>;

/// The reservation map of each mail store, by the root of the store.
type StoreReservations = Mutex<HashMap<PathBuf, Arc<Reservations>>>;

/// The bytes reserved for each account of each mail store by writers that
/// passed the quota check and have not stored their bytes yet. The map
/// lives for the life of the process: a reservation that is released has to
/// be seen by the next writer, whoever it is.
static RESERVED_BYTES: OnceLock<StoreReservations> = OnceLock::new();

/// The reservation map of the mail store rooted at `data_dir`. The account
/// is reserved inside its own store: the same account name in two stores
/// is two different accounts with two different quotas.
fn store_reservations(data_dir: &Path) -> Arc<Reservations> {
	store_entry(&RESERVED_BYTES, data_dir)
}

/// Bytes reserved for one account by a writer that passed the quota check
/// and has not stored them yet. The reservation is released when the guard
/// is dropped, so a write that fails or is cancelled does not leave the
/// account charged.
pub(crate) struct Reservation {
	reservations: Arc<Reservations>,
	account: String,
	size: u64,
	/// The bytes reserved for the account the moment this one was added,
	/// this one included.
	reserved: u64,
}

impl Reservation {
	/// The bytes reserved for the account when this reservation was made,
	/// counting this one: what the usage read afterwards must be added to.
	pub(crate) fn reserved(&self) -> u64 {
		self.reserved
	}
}

impl Drop for Reservation {
	fn drop(&mut self) {
		let mut reserved = self.reservations.lock().unwrap_or_else(|e| e.into_inner());
		if let Some(bytes) = reserved.get_mut(&self.account) {
			*bytes = bytes.saturating_sub(self.size);
			if *bytes == 0 {
				reserved.remove(&self.account);
			}
		}
	}
}

/// Reserve `size` bytes for `account` of the mail store rooted at
/// `data_dir`, before the usage of the account is read.
///
/// The order is what closes the race. The reservation is added first, so
/// every writer that reserves after this one sees it. Then the caller reads
/// the usage, and refuses when `usage + reservation.reserved()` is over the
/// limit. A writer that finished in between had stored its bytes before it
/// dropped its reservation, so either its reservation is still counted in
/// `reserved()`, or its bytes are already in the usage read after it: at
/// worst it is counted twice, which refuses a little more and never less.
///
/// The returned guard releases the reservation when it is dropped, so a
/// refusal, a failed write or a cancelled request does not leave the account
/// charged. The map is held for the arithmetic only: no I/O and no await
/// happens under it.
pub(crate) fn reserve(data_dir: &Path, account: &str, size: u64) -> Reservation {
	let reservations = store_reservations(data_dir);
	let reserved = {
		let mut reserved = reservations.lock().unwrap_or_else(|e| e.into_inner());
		let entry = reserved.entry(account.to_string()).or_default();
		*entry = entry.saturating_add(size);
		*entry
	};
	Reservation {
		reservations,
		account: account.to_string(),
		size,
		reserved,
	}
}

/// The bytes reserved for `account` in the store rooted at `data_dir` by
/// uploads that passed the quota check and have not stored their blob yet.
/// Every check that compares usage with a quota adds them, so a reservation
/// counts for whoever asks while the blob is on its way.
pub(crate) fn reserved_bytes(data_dir: &Path, account: &str) -> u64 {
	store_reservations(data_dir)
		.lock()
		.unwrap_or_else(|e| e.into_inner())
		.get(account)
		.copied()
		.unwrap_or(0)
}

/// How long a read of an account's usage serves the admission checks of
/// the SMTP sessions of the store.
const USAGE_TTL: Duration = Duration::from_secs(10);

/// Most accounts whose usage a store keeps at once.
const USAGE_KEPT_ACCOUNTS: usize = 1024;

/// The usage each account of a transaction has been read at: an account is
/// read at most once per transaction.
pub(crate) type UsageMemo = HashMap<String, u64>;

/// One read of an account's usage on disk, and the bytes this process stored
/// for the account since. While the read runs the entry is `pending`: the
/// bytes stored meanwhile are added to it, and the read is added when it ends.
struct KeptUsage {
	read: Instant,
	bytes: u64,
	pending: bool,
	/// Whether a store was noted during or after the read. The figure may
	/// then count its bytes twice, the read having seen them too.
	noted: bool,
}

/// The usage reads of one mail store, kept for [`USAGE_TTL`].
type KeptUsages = Mutex<HashMap<String, KeptUsage>>;

/// The kept usage of each mail store, by the root of the store, so every
/// quota of the store (the listeners and the delivery path) shares it.
static KEPT_USAGE: OnceLock<Mutex<HashMap<PathBuf, Arc<KeptUsages>>>> = OnceLock::new();

/// The kept usage of the mail store rooted at `data_dir`.
fn store_kept(data_dir: &Path) -> Arc<KeptUsages> {
	store_entry(&KEPT_USAGE, data_dir)
}

/// Make room for one more account in `kept`: entries past their TTL go
/// first, then every entry that is not a read under way.
fn make_room(kept: &mut HashMap<String, KeptUsage>, now: Instant, ttl: Duration) {
	if kept.len() < USAGE_KEPT_ACCOUNTS {
		return;
	}
	kept.retain(|_, entry| entry.pending || now.duration_since(entry.read) < ttl);
	if kept.len() >= USAGE_KEPT_ACCOUNTS {
		kept.retain(|_, entry| entry.pending);
	}
}

/// Quota checks for local accounts.
pub struct MailboxQuota {
	/// The bytes an account stores on disk.
	usage: UsageProbe,
	/// The bytes reserved for an account by writers that have not stored them
	/// yet; added to `usage` at each check, never kept with it.
	reserved: UsageProbe,
	default_bytes: u64,
	delivery_locks: Arc<DeliveryLocks>,
	kept: Arc<KeptUsages>,
	/// How long a read of an account's usage serves the checks that follow.
	kept_for: Duration,
}

impl std::fmt::Debug for MailboxQuota {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("MailboxQuota")
			.field("default_bytes", &self.default_bytes)
			.finish_non_exhaustive()
	}
}

impl MailboxQuota {
	/// Read the usage of every check again, with no kept read (tests only).
	#[cfg(test)]
	pub(crate) fn without_kept_reads(mut self) -> Self {
		self.kept_for = Duration::ZERO;
		self
	}

	/// Quota checks reading usage from `usage`, with `default_bytes` for an
	/// account that has no quota of its own or of its domain.
	pub fn new(usage: impl Fn(&str) -> u64 + Send + Sync + 'static, default_bytes: u64) -> Self {
		MailboxQuota {
			usage: Arc::new(usage),
			reserved: Arc::new(|_: &str| 0),
			default_bytes,
			delivery_locks: Arc::new(Mutex::new(HashMap::new())),
			kept: Arc::default(),
			kept_for: USAGE_TTL,
		}
	}

	/// Quota checks reading the mail stored under `data_dir`, the way IMAP
	/// QUOTA measures it.
	pub fn on_disk(data_dir: PathBuf, crypto: MessageCrypto, default_bytes: u64) -> Self {
		let delivery_locks = store_locks(&data_dir);
		let kept = store_kept(&data_dir);
		let reserved_dir = data_dir.clone();
		let mut quota = MailboxQuota::new(
			move |account| crate::imap::mailbox::account_usage(&data_dir, account, &crypto),
			default_bytes,
		);
		let reserved: UsageProbe =
			Arc::new(move |account: &str| reserved_bytes(&reserved_dir, account));
		quota.reserved = reserved;
		quota.delivery_locks = delivery_locks;
		quota.kept = kept;
		quota
	}

	/// The quota in force for `account`; `None` is no limit.
	pub fn limit(&self, directory: &Directory, account: &str) -> Option<u64> {
		limit_for(directory, account, self.default_bytes)
	}

	/// The usage of `account` for an admission check of a transaction whose
	/// reads are in `memo`: read at most once per transaction, and a read of
	/// the store kept for [`USAGE_TTL`] serves every session meanwhile.
	fn usage_for(&self, memo: &mut UsageMemo, account: &str) -> u64 {
		if let Some(bytes) = memo.get(account) {
			return *bytes;
		}
		let reserved = (self.reserved)(account);
		let bytes = self.kept_usage(account, false).saturating_add(reserved);
		memo.insert(account.to_string(), bytes);
		bytes
	}

	/// Whether `account` is refused by `refuses`, asked of the usage the
	/// transaction sees. A refusal is never decided on a kept figure that a
	/// noted store may have counted twice: the account is read again, once,
	/// and that read answers the checks that follow.
	fn refused(&self, memo: &mut UsageMemo, account: &str, refuses: impl Fn(u64) -> bool) -> bool {
		if !refuses(self.usage_for(memo, account)) {
			return false;
		}
		let reserved = (self.reserved)(account);
		let bytes = self.kept_usage(account, true).saturating_add(reserved);
		memo.insert(account.to_string(), bytes);
		refuses(bytes)
	}

	/// The bytes of `account` on disk as the store kept them, read again once
	/// the kept read is older than [`USAGE_TTL`], or, when `exact` asks for
	/// it, once a store was noted during or after it. The scan runs with no lock
	/// held. The entry is pending while its scan runs, so a store noted in
	/// the meantime is added to it.
	fn kept_usage(&self, account: &str, exact: bool) -> u64 {
		let now = Instant::now();
		let owns_entry = {
			let mut kept = self.kept.lock().unwrap_or_else(|e| e.into_inner());
			let existing = kept.get(account).map(|entry| {
				(
					entry.pending,
					now.duration_since(entry.read) < self.kept_for,
					entry.bytes,
					entry.noted,
				)
			});
			match existing {
				// Another read of this account is under way: this one reads alone
				// and leaves its entry to that read.
				Some((true, _, _, _)) => false,
				Some((false, true, bytes, noted)) if !(exact && noted) => return bytes,
				_ => {
					make_room(&mut kept, now, self.kept_for);
					let entry = KeptUsage {
						read: now,
						bytes: 0,
						pending: true,
						noted: false,
					};
					kept.insert(account.to_string(), entry);
					true
				}
			}
		};
		let read = crate::util::blocking::may_block(|| (self.usage)(account));
		if !owns_entry {
			return read;
		}
		let mut kept = self.kept.lock().unwrap_or_else(|e| e.into_inner());
		match kept.get_mut(account) {
			Some(entry) if entry.pending => {
				entry.bytes = entry.bytes.saturating_add(read);
				entry.pending = false;
				entry.bytes
			}
			_ => read,
		}
	}

	/// The usage of `account` now: the reservations are read first and the
	/// disk after, so that a writer which stores and then releases its
	/// reservation is never missed (see [`reserve`]).
	fn usage_now(&self, account: &str) -> u64 {
		let reserved = (self.reserved)(account);
		(self.usage)(account).saturating_add(reserved)
	}

	/// Count `size` bytes this process stored for `account` in the kept
	/// usage of its store, so the checks that follow see them. An entry whose
	/// read is still under way takes them too.
	pub(crate) fn note_stored(&self, account: &str, size: u64) {
		let mut kept = self.kept.lock().unwrap_or_else(|e| e.into_inner());
		if let Some(entry) = kept.get_mut(account) {
			entry.bytes = entry.bytes.saturating_add(size);
			entry.noted = true;
		}
	}

	/// Whether `account` already stores at least its quota, as the transaction
	/// whose reads are in `memo` sees it.
	pub fn is_full(&self, directory: &Directory, account: &str, memo: &mut UsageMemo) -> bool {
		self.limit(directory, account)
			.is_some_and(|limit| self.refused(memo, account, |used| used >= limit))
	}

	/// Whether `size` more bytes would put `account` over its quota.
	pub fn would_overflow(&self, directory: &Directory, account: &str, size: u64) -> bool {
		self.limit(directory, account)
			.is_some_and(|limit| self.usage_now(account).saturating_add(size) > limit)
	}

	/// The shared lock for one final account's synchronous copy admission.
	pub(crate) fn delivery_lock(&self, account: &str) -> Arc<Mutex<()>> {
		account_lock(&self.delivery_locks, account)
	}

	/// The recipients among `recipients` that are a local account `size`
	/// more bytes would put over its quota, as the transaction whose reads
	/// are in `memo` sees the usage.
	pub fn overflowing(
		&self,
		directory: &Directory,
		recipients: &[String],
		size: u64,
		memo: &mut UsageMemo,
	) -> Vec<String> {
		self.over_quota(directory, recipients, |account, limit| {
			self.refused(memo, account, |used| used.saturating_add(size) > limit)
		})
	}

	/// [`overflowing`](Self::overflowing) against the usage read now, for the
	/// paths that refuse a request themselves.
	pub fn overflowing_now(
		&self,
		directory: &Directory,
		recipients: &[String],
		size: u64,
	) -> Vec<String> {
		self.over_quota(directory, recipients, |account, limit| {
			self.usage_now(account).saturating_add(size) > limit
		})
	}

	fn over_quota(
		&self,
		directory: &Directory,
		recipients: &[String],
		mut over: impl FnMut(&str, u64) -> bool,
	) -> Vec<String> {
		let mut full = Vec::new();
		for recipient in recipients {
			let account = Address::parse(recipient)
				.ok()
				.map(|address| directory.resolve(&address));
			let Some(Resolution::Account(name)) = account else {
				continue;
			};
			if self
				.limit(directory, &name)
				.is_some_and(|limit| over(&name, limit))
			{
				full.push(recipient.clone());
			}
		}
		full
	}
}

pub(crate) mod admission_wait;

#[cfg(test)]
mod tests;
