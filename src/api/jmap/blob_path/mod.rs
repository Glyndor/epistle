//! Where a blob lives under `<data_dir>/blobs/`.
//!
//! Blobs were stored flat. One directory holding every blob an install has
//! ever accepted makes the two periodic passes that walk it — the reclaim
//! sweep and the quota usage count — proportional to the whole history rather
//! than to what is there now, and most filesystems slow down badly past a few
//! tens of thousands of entries in a single directory.
//!
//! **The shard comes from the end of the id, not the start.** Blob ids are
//! UUIDv7, whose first 48 bits are a timestamp: every blob written in the same
//! era shares its leading characters, so sharding on them would file almost
//! everything into one bucket. That failure is invisible — the layout looks
//! sharded and behaves exactly like the flat directory it replaced. The tail
//! of a v7 UUID is random, so that is what is used.
//!
//! Reads fall back to the flat location when the sharded one is absent, so an
//! upgrade needs no migration step and blobs written by an older version keep
//! being served.
//!
//! **Each account has its own partition.** New uploads go under
//! `blobs/accounts/<account>/ab/cd/<id>`, so a blob is only ever found under
//! the name of the account that uploaded it. The flat and sharded layouts
//! directly under `blobs/` are the shared pool older versions wrote; they
//! are still read, where the `.owner` sidecar ties each blob to its account.
//! The partitions sit under a fixed `accounts` directory rather than straight
//! under `blobs/` so an account named like a shard (`ab`) can never be taken
//! for one.
//!
//! **The walk only descends into what the store writes.** A name read off the
//! disk is never joined into a path as it came: a shard directory is accepted
//! only if it has exactly the shape [`shard_dir`] produces, a payload only if
//! its name is exactly what [`write_path`] produces, and the path handed back
//! is rebuilt from the parsed value. So a directory or file that this module
//! did not write, whatever it is called, is not part of the sweep.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use uuid::Uuid;

use crate::directory_store::AccountId;
use crate::storage::BlobAccount;
use crate::util::path_containment::{contained, contained_subdir};

/// The directory under the blob root that holds one partition per account.
const PARTITIONS_DIR: &str = "accounts";

/// The file inside a partition that records the identifier of the account it
/// belongs to. It carries the same name as the marker of the account's
/// mailbox (`accounts/<name>/account.id`) and holds the identifier and a
/// newline.
///
/// A partition written before the identifier was recorded has no marker: it
/// belongs to whoever holds the name, as it did before.
pub(crate) const PARTITION_ID: &str = "account.id";

/// The suffix of the sidecar that records the identifier of the account that
/// holds a shared blob. It sits beside the payload and the `.owner` sidecar,
/// and is removed with them. Its content is the identifier and a newline.
pub(crate) const OWNER_ID_SUFFIX: &str = ".owner-id";

/// Every name a blob is stored under: the payload, which has no suffix, then
/// its sidecars. Whatever removes, counts or skips the files of a blob reads
/// this list. The order is that of a removal: `.owner` goes last, because a
/// pass finds a shared blob by it, so one cut at any step is finished by the
/// next.
pub(crate) const SUFFIXES: [&str; 4] = ["", ".type", OWNER_ID_SUFFIX, ".owner"];

/// Who the partition of an account belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Partition {
	/// The partition records no identifier: it belongs to whoever holds the
	/// name, as it did before the identifier was recorded.
	Unclaimed,
	/// The partition records the identifier of the account.
	Claimed(AccountId),
	/// The partition records the identifier of another account, or records one
	/// and the account has none to compare with it.
	Foreign(AccountId),
}

impl Partition {
	/// Whether the account may read the partition and write into it. A
	/// partition that records another account's identifier holds blobs that
	/// are not this account's: it is neither read nor written, and a removal
	/// leaves it as it is.
	pub(crate) fn is_ours(self) -> bool {
		!matches!(self, Partition::Foreign(_))
	}
}

/// The root of the blob store.
pub(crate) fn blob_root(data_dir: &Path) -> PathBuf {
	data_dir.join("blobs")
}

/// The root the private directories of the store are created under: the data
/// dir with its links resolved. [`account_dir`] and [`account_path`] hand back
/// paths already resolved, so a data dir reached through a link still has every
/// path below it under this root.
pub(crate) fn private_root(data_dir: &Path) -> std::io::Result<PathBuf> {
	contained(data_dir, data_dir)
}

/// `<data_dir>/blobs/accounts/<account>`: the account's partition. Fails
/// when the path would leave the blob root, including through a link at
/// the account's name.
pub(crate) fn account_dir(data_dir: &Path, account: &BlobAccount) -> std::io::Result<PathBuf> {
	let partitions = contained(data_dir, &blob_root(data_dir).join(PARTITIONS_DIR))?;
	contained_subdir(&partitions, account.as_str())
}

/// The partition of `account` and who it belongs to: the account that holds
/// the name now, the account the partition records, or another one.
///
/// A partition whose marker is there but cannot be read, is not a regular
/// file or does not hold an identifier is an error: nothing can tell whose it
/// is, so it is neither read nor written. A partition with no marker belongs
/// to whoever holds the name, as before. Only the marker is read: a request is
/// refused by a marker that records another identifier, or any identifier when
/// the account has none yet, whether or not the partition holds anything.
pub(crate) fn partition_of(data_dir: &Path, account: &BlobAccount) -> std::io::Result<Partition> {
	let recorded = checked_partition_id(data_dir, account)?;
	Ok(match (account.id(), recorded) {
		(Some(current), Some(recorded)) if current == recorded => Partition::Claimed(recorded),
		(current, Some(recorded)) => {
			if current.is_none() {
				account.log_refused_without_id();
			}
			Partition::Foreign(recorded)
		}
		(_, None) => Partition::Unclaimed,
	})
}

/// The identifier the partition of `account` records, when it records one:
/// `None` for a partition with no marker, and for any marker that cannot be
/// read (see [`checked_partition_id`] for the error that says so).
pub(crate) fn partition_id(data_dir: &Path, account: &BlobAccount) -> Option<AccountId> {
	checked_partition_id(data_dir, account).ok().flatten()
}

/// The identifier the partition of `account` records. `Ok(None)` only when
/// there is no marker, or no partition: the partition then belongs to whoever
/// holds the name. A marker that is not a regular file, that is longer than a
/// marker, that cannot be read or that does not hold an identifier is an
/// error, never an absent partition.
pub(crate) fn checked_partition_id(
	data_dir: &Path,
	account: &BlobAccount,
) -> std::io::Result<Option<AccountId>> {
	let dir = match account_dir(data_dir, account) {
		Ok(dir) => dir,
		Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
		Err(error) => return Err(error),
	};
	read_id_file(&dir.join(PARTITION_ID))
}

/// Read an identifier file: the marker of a partition, or the `.owner-id`
/// sidecar of a shared blob. Absent is `Ok(None)`. A file that is not a
/// regular file (a link included), is longer than a marker, cannot be read or
/// does not hold an identifier is an error.
pub(crate) fn read_id_file(path: &Path) -> std::io::Result<Option<AccountId>> {
	let meta = match std::fs::symlink_metadata(path) {
		Ok(meta) => meta,
		Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
		Err(error) => return Err(error),
	};
	if !meta.is_file() {
		return Err(invalid("the identifier file is not a regular file"));
	}
	if meta.len() > crate::storage::blob_backend::MAX_MARKER {
		return Err(invalid("the identifier file is longer than a marker"));
	}
	let bytes = read_record(path, crate::storage::blob_backend::MAX_MARKER)?;
	crate::storage::blob_backend::parse_marker(&bytes)
		.map(Some)
		.map_err(invalid)
}

/// The first `cap + 1` bytes of the record at `path`.
pub(crate) fn read_record(path: &Path, cap: u64) -> std::io::Result<Vec<u8>> {
	use std::io::Read;
	let mut bytes = Vec::new();
	std::fs::File::open(path)?
		.take(cap + 1)
		.read_to_end(&mut bytes)?;
	Ok(bytes)
}

fn invalid(reason: &'static str) -> std::io::Error {
	std::io::Error::new(ErrorKind::InvalidData, reason)
}

/// Whether the partition of `account` holds a payload. The walk ends at the
/// first one it finds. A partition that cannot be walked is an error, never an
/// empty one.
pub(crate) fn holds_payload(data_dir: &Path, account: &BlobAccount) -> std::io::Result<bool> {
	let dir = match account_dir(data_dir, account) {
		Ok(dir) => dir,
		Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
		Err(error) => return Err(error),
	};
	let mut failed = None;
	for outer in shards_in(data_dir, &dir, &mut failed) {
		let outer_path = dir.join(outer.dir_name());
		for inner in shards_in(data_dir, &outer_path, &mut failed) {
			let shard = outer_path.join(inner.dir_name());
			if has_payload(data_dir, &shard, &mut failed) {
				return Ok(true);
			}
		}
	}
	failed.map_or(Ok(false), Err)
}

/// Record the identifier of the account in its partition, and say whether the
/// partition is then the account's. A marker is written only when there is
/// none: one that records another identifier stays as it is, and only the
/// ownership pass replaces it (see [`replace_marker`]).
///
/// The write is atomic and owner-only, so a reader sees the old marker or
/// the new one and never half of one. An account without an identifier
/// records none: a partition with no marker is then its own, as it was before,
/// and one that records an identifier is not.
pub(crate) fn claim_partition(data_dir: &Path, account: &BlobAccount) -> std::io::Result<bool> {
	let dir = account_dir(data_dir, account)?;
	// The partition is made here, and its mode pinned, whether or not it
	// already carries its marker: a partition an older version left at a
	// looser mode is tightened to `0700` by this call.
	crate::storage::create_private_dir(&private_root(data_dir)?, &dir)?;
	let standing = checked_partition_id(data_dir, account)?;
	let Some(id) = account.id() else {
		if standing.is_some() {
			account.log_refused_without_id();
		}
		return Ok(standing.is_none());
	};
	if let Some(standing) = standing {
		return Ok(standing == id);
	}
	write_marker(&dir, id)?;
	Ok(true)
}

/// Give the partition of `account` its identifier in place of `retired`, and
/// say whether it did. The marker is read again right before the write, and is
/// replaced only while it still records `retired`. The caller has established
/// that no account holds `retired` and that the partition holds no payload.
///
/// The steps, in order: the marker is set to a fresh identifier that no
/// account holds, so that from then on every put is refused or takes its
/// payload back; the partition is then looked at for a payload. A payload
/// there is the former holder's, so `retired` is written back and the answer
/// is `false`. When the look fails, `retired` is written back and the error
/// is returned. Otherwise the identifier of the account is written. A stop
/// after the first step leaves a marker that nobody holds and no payload: the
/// next pass treats it as retired and finishes the handover.
pub(crate) fn replace_marker(
	data_dir: &Path,
	account: &BlobAccount,
	retired: AccountId,
) -> std::io::Result<bool> {
	let Some(id) = account.id() else {
		return Ok(false);
	};
	let dir = account_dir(data_dir, account)?;
	if checked_partition_id(data_dir, account)? != Some(retired) {
		return Ok(false);
	}
	write_marker(&dir, AccountId::new())?;
	crate::pause::at("blob_marker_replaced", &data_dir.display().to_string());
	match holds_payload(data_dir, account) {
		Ok(true) => {
			write_marker(&dir, retired)?;
			Ok(false)
		}
		Ok(false) => {
			write_marker(&dir, id)?;
			Ok(true)
		}
		Err(error) => {
			let _ = write_marker(&dir, retired);
			Err(error)
		}
	}
}

/// Whether the marker of the partition of `account` still records what
/// [`claim_partition`] accepted: its identifier, or none for an account
/// without one. A put asks this after its payload is written.
pub(crate) fn still_claimed(data_dir: &Path, account: &BlobAccount) -> std::io::Result<bool> {
	let standing = checked_partition_id(data_dir, account)?;
	Ok(match account.id() {
		Some(id) => standing == Some(id),
		None => standing.is_none(),
	})
}

/// The marker and the blobs it holds live in the same directory.
fn write_marker(dir: &Path, id: AccountId) -> std::io::Result<()> {
	crate::storage::write_secret(&dir.join(PARTITION_ID), format!("{id}\n").as_bytes())
}

/// The sidecar of the file at `payload` named `suffix`: the same path with
/// the suffix appended. `""` gives the payload itself.
pub(crate) fn sidecar_path(payload: &Path, suffix: &str) -> PathBuf {
	let mut name = payload.as_os_str().to_owned();
	name.push(suffix);
	PathBuf::from(name)
}

/// The identifier a shared blob records in its `.owner-id` sidecar, which sits
/// beside the payload at `payload`. `None` when it records none.
pub(crate) fn shared_owner_id(payload: &Path, blob_id: Uuid) -> std::io::Result<Option<AccountId>> {
	read_id_file(&payload.with_file_name(format!("{blob_id}{OWNER_ID_SUFFIX}")))
}

/// The `.owner` sidecar of the shared blob at `payload`, with its path: the one
/// beside the payload, or the sharded one the ownership backfill writes for a
/// flat payload. `None` when neither is there.
pub(crate) fn shared_owner(
	data_dir: &Path,
	payload: &Path,
	blob_id: Uuid,
) -> std::io::Result<Option<(PathBuf, Vec<u8>)>> {
	for path in [
		sidecar_path(payload, ".owner"),
		read_path(data_dir, blob_id, ".owner"),
	] {
		match read_record(&path, crate::storage::blob_backend::MAX_OWNER) {
			Ok(owner) => return Ok(Some((path, owner))),
			Err(error) if error.kind() == ErrorKind::NotFound => {}
			Err(error) => return Err(error),
		}
	}
	Ok(None)
}

/// Whether the identifier a shared blob records is `account`'s. A blob that
/// records one belongs to that identifier, so an account that has none, one
/// served by a SQL or LDAP directory or one not assigned an identifier yet,
/// is not its owner whatever `.owner` names.
pub(crate) fn holds_record(recorded: AccountId, account: &BlobAccount) -> bool {
	account.id() == Some(recorded)
}

/// Whether the shared blob at `payload` may be read or removed by `account`.
///
/// When the blob records an identifier, that alone decides. Otherwise the
/// `.owner` sidecar has to name the account. A blob with no record that names
/// the account belongs to nobody who asks.
pub(crate) fn shared_is_ours(
	data_dir: &Path,
	payload: &Path,
	blob_id: Uuid,
	account: &BlobAccount,
) -> std::io::Result<bool> {
	if let Some(recorded) = shared_owner_id(payload, blob_id)? {
		return Ok(holds_record(recorded, account));
	}
	Ok(shared_owner(data_dir, payload, blob_id)?
		.is_some_and(|(_, owner)| owner == account.as_str().as_bytes()))
}

/// Where `account` keeps the file for `blob_id`: its partition, sharded the
/// same way as the shared pool. `suffix` is `""` for the payload, or
/// `.type` / `.owner` for a sidecar.
pub(crate) fn account_path(
	data_dir: &Path,
	account: &BlobAccount,
	blob_id: Uuid,
	suffix: &str,
) -> std::io::Result<PathBuf> {
	let bytes = blob_id.as_bytes();
	Ok(account_dir(data_dir, account)?
		.join(Shard(bytes[14]).dir_name())
		.join(Shard(bytes[15]).dir_name())
		.join(format!("{blob_id}{suffix}")))
}

/// One level of the shard tree: the index of a bucket among the 256 a level
/// holds. Two levels is 65,536 buckets, which keeps a directory small well
/// past any single-node install.
///
/// A `Shard` comes either from a byte of the blob id, when writing, or from a
/// directory name that has exactly the shape [`Shard::dir_name`] produces,
/// when walking. Either way the directory name is rendered from the index,
/// never taken from the disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Shard(u8);

impl Shard {
	/// The directory name `dir_name` renders and `parse` accepts: two
	/// lowercase hex digits.
	const NAME_LEN: usize = 2;

	/// Accept a directory name only if it is exactly what [`Shard::dir_name`]
	/// would have written: two lowercase hex digits, nothing else. Uppercase,
	/// a third character, `..` and an empty name are all refused.
	fn parse(name: &str) -> Option<Shard> {
		let lower_hex = |byte: u8| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte);
		if name.len() != Self::NAME_LEN || !name.bytes().all(lower_hex) {
			return None;
		}
		u8::from_str_radix(name, 16).ok().map(Shard)
	}

	fn dir_name(self) -> String {
		format!("{:02x}", self.0)
	}
}

/// The directory `blob_id` shards into.
///
/// Taking a [`Uuid`] rather than a string is the whole safety argument. A
/// caller cannot hand this a path fragment, because the only way to get one
/// is to parse it and parsing rejects anything that is not a UUID. The
/// previous version checked at run time, which a new caller could reach with
/// a bad value and only find out when it ran; this one they cannot write.
///
/// The last two bytes of the id are the last four hex characters of its
/// string form, so `ab/cd` for an id ending in `abcd`.
pub(super) fn shard_dir(data_dir: &Path, blob_id: Uuid) -> PathBuf {
	let bytes = blob_id.as_bytes();
	let outer = Shard(bytes[14]);
	let inner = Shard(bytes[15]);
	blob_root(data_dir)
		.join(outer.dir_name())
		.join(inner.dir_name())
}

/// Where a file for `blob_id` goes in the shared pool. `suffix` is `""` for
/// the payload, or `.type` / `.owner` for a sidecar. Uploads no longer land
/// here; the startup ownership backfill still records owners for blobs that
/// are already in the pool.
pub(crate) fn write_path(data_dir: &Path, blob_id: Uuid, suffix: &str) -> PathBuf {
	shard_dir(data_dir, blob_id).join(format!("{blob_id}{suffix}"))
}

/// Where an existing file for `blob_id` in the shared pool is, preferring
/// the sharded location and falling back to the flat one an older version
/// wrote.
///
/// The fallback is what makes this upgrade free: nothing has to be moved, and
/// a blob written before this change is still found.
pub(crate) fn read_path(data_dir: &Path, blob_id: Uuid, suffix: &str) -> PathBuf {
	let sharded = write_path(data_dir, blob_id, suffix);
	if sharded.exists() {
		return sharded;
	}
	blob_root(data_dir).join(format!("{blob_id}{suffix}"))
}

/// Every blob payload under the store, in the shared pool and in every
/// account partition, as `(id, path)`.
///
/// Sidecars are skipped: they sit next to their payload, in the same
/// directory, and a caller that wants one asks for it there.
///
/// Only the layouts the store writes are visited: payloads directly under
/// the root, payloads two shard levels down, and the same two shard levels
/// inside each partition. Every path returned is rebuilt from validated
/// parts, so it is under [`blob_root`] by construction.
pub(crate) fn walk(data_dir: &Path) -> Vec<(Uuid, PathBuf)> {
	let mut out = walk_shared(data_dir);
	for account in partitions(data_dir) {
		out.extend(walk_account(data_dir, &account));
	}
	out
}

/// The payloads in the shared pool older versions wrote: flat, and two
/// shard levels down.
///
/// The walk starts from `data_dir`, so `blobs` is checked as part of the
/// path: a link there, whether it points outside the data directory or inside
/// it, reads as an empty pool and is not walked.
pub(crate) fn walk_shared(data_dir: &Path) -> Vec<(Uuid, PathBuf)> {
	let mut out = Vec::new();
	let root = blob_root(data_dir);
	collect(data_dir, &root, "", &mut out, &mut None);
	collect_sharded(data_dir, &root, "", &mut out, &mut None);
	out
}

/// [`walk_shared`] for a caller that must not take a walk that failed for an
/// empty pool: a folder that cannot be read (anything but being absent) is an
/// error, and so is a link at `blobs`. A pool that is not there is empty.
pub(crate) fn try_walk_shared(data_dir: &Path) -> std::io::Result<Vec<(Uuid, PathBuf)>> {
	try_walk_pool(data_dir, "")
}

/// The `.owner` sidecars of the shared pool, each as the payload path it sits
/// beside, whether or not the payload is there. Fails as [`try_walk_shared`]
/// does.
pub(crate) fn try_walk_shared_owners(data_dir: &Path) -> std::io::Result<Vec<(Uuid, PathBuf)>> {
	try_walk_pool(data_dir, ".owner")
}

fn try_walk_pool(data_dir: &Path, suffix: &str) -> std::io::Result<Vec<(Uuid, PathBuf)>> {
	let (out, failed) = walk_pool(data_dir, suffix);
	failed.map_or(Ok(out), Err)
}

/// [`try_walk_shared`] for a caller that goes on past a folder that cannot be
/// read: the payloads it could reach, and the first failure it met.
pub(crate) fn walk_shared_noting(data_dir: &Path) -> (Vec<(Uuid, PathBuf)>, Failed) {
	walk_pool(data_dir, "")
}

fn walk_pool(data_dir: &Path, suffix: &str) -> (Vec<(Uuid, PathBuf)>, Failed) {
	let mut out = Vec::new();
	let root = blob_root(data_dir);
	let mut failed = None;
	collect(data_dir, &root, suffix, &mut out, &mut failed);
	collect_sharded(data_dir, &root, suffix, &mut out, &mut failed);
	(out, failed)
}

/// The payloads in one account's partition.
pub(crate) fn walk_account(data_dir: &Path, account: &BlobAccount) -> Vec<(Uuid, PathBuf)> {
	let mut out = Vec::new();
	if let Ok(dir) = account_dir(data_dir, account) {
		collect_sharded(data_dir, &dir, "", &mut out, &mut None);
	}
	out
}

/// The account partitions present on disk. A directory name is accepted
/// only if it would pass [`BlobAccount::new`], and a link is refused by
/// [`account_dir`] when the partition is opened.
fn partitions(data_dir: &Path) -> Vec<BlobAccount> {
	let Ok(entries) =
		crate::util::fs_walk::rooted::read_dir(data_dir, blob_root(data_dir).join(PARTITIONS_DIR))
	else {
		return Vec::new();
	};
	entries
		.flatten()
		.filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
		.filter_map(|entry| entry.file_name().to_str().and_then(BlobAccount::new))
		.collect()
}

/// The first failure a walk met, other than a folder being absent. The walks
/// that need no more than what they could read leave it as `&mut None` and
/// never look at it.
pub(crate) type Failed = Option<std::io::Error>;

/// Keep `error` as the walk's failure unless a folder merely is not there.
fn note(failed: &mut Failed, error: std::io::Error) {
	if error.kind() != std::io::ErrorKind::NotFound && failed.is_none() {
		*failed = Some(error);
	}
}

/// Append the files two shard levels below `dir` to `out`, as [`collect`] does.
fn collect_sharded(
	root: &Path,
	dir: &Path,
	suffix: &str,
	out: &mut Vec<(Uuid, PathBuf)>,
	failed: &mut Failed,
) {
	for outer in shards_in(root, dir, failed) {
		let outer_path = dir.join(outer.dir_name());
		for inner in shards_in(root, &outer_path, failed) {
			collect(
				root,
				&outer_path.join(inner.dir_name()),
				suffix,
				out,
				failed,
			);
		}
	}
}

/// The shard directories directly inside `dir`, in index order.
///
/// The listing decides which of the 256 buckets exist; the names the walk
/// then joins are rendered from those indices. A directory the store did
/// not write has no index and is never descended into, whether it is an
/// operator's `lost+found`, a `tmp`, an uppercase `AB` or a `..`. A symlink
/// is refused even when its name fits, because what it points at is not
/// something this module wrote either.
fn shards_in(root: &Path, dir: &Path, failed: &mut Failed) -> Vec<Shard> {
	let entries = match crate::util::fs_walk::rooted::read_dir(root, dir) {
		Ok(entries) => entries,
		Err(error) => {
			note(failed, error);
			return Vec::new();
		}
	};
	let mut present = [false; 256];
	for entry in entries.flatten() {
		let is_real_dir = entry.file_type().is_ok_and(|kind| kind.is_dir());
		if let Some(name) = entry.file_name().to_str()
			&& let Some(shard) = Shard::parse(name)
			&& is_real_dir
		{
			present[usize::from(shard.0)] = true;
		}
	}
	(0..=u8::MAX)
		.filter(|index| present[usize::from(*index)])
		.map(Shard)
		.collect()
}

/// Append the files named `<id><suffix>` directly inside `dir` to `out`, as
/// the payload path of `<id>`. An empty suffix gives the payloads.
///
/// A payload is named by its bare id, rendered the way `write_path` renders
/// it: hyphenated, lowercase. The name is parsed and then rendered again,
/// and only an exact round trip counts, so `.type` and `.owner` sidecars,
/// an uppercase spelling and anything that is not a UUID are all skipped as
/// not written by us. The path returned is `dir` joined with that
/// rendering, not the entry's own path.
fn collect(
	root: &Path,
	dir: &Path,
	suffix: &str,
	out: &mut Vec<(Uuid, PathBuf)>,
	failed: &mut Failed,
) {
	let entries = match crate::util::fs_walk::rooted::read_dir(root, dir) {
		Ok(entries) => entries,
		Err(error) => {
			note(failed, error);
			return;
		}
	};
	for entry in entries.flatten() {
		if !entry.file_type().is_ok_and(|kind| kind.is_file()) {
			continue;
		}
		if let Some(id) = entry
			.file_name()
			.to_str()
			.and_then(|name| named(name, suffix))
		{
			out.push((id, dir.join(id.to_string())));
		}
	}
}

/// The id a file named `<id><suffix>` carries, when `name` is one.
fn named(name: &str, suffix: &str) -> Option<Uuid> {
	let name = name.strip_suffix(suffix)?;
	Uuid::parse_str(name)
		.ok()
		.filter(|id| id.to_string() == name)
}

/// Whether `dir` holds a payload directly, stopping at the first one.
fn has_payload(root: &Path, dir: &Path, failed: &mut Failed) -> bool {
	let entries = match crate::util::fs_walk::rooted::read_dir(root, dir) {
		Ok(entries) => entries,
		Err(error) => {
			note(failed, error);
			return false;
		}
	};
	entries.flatten().any(|entry| {
		entry.file_type().is_ok_and(|kind| kind.is_file())
			&& entry
				.file_name()
				.to_str()
				.is_some_and(|name| named(name, "").is_some())
	})
}

#[cfg(test)]
mod tests;
