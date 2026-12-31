//! Filesystem implementation of [`BlobBackend`]: one partition per account
//! under `<data_dir>/blobs/accounts/`, sharded two levels by the tail of the
//! UUID, with the shared pool older versions wrote still read as a fallback.
//! Behind a trait so an operator can swap it for [`super::S3Backend`]
//! without code changes.
//!
//! The pathing logic is delegated to [`crate::api::jmap::blob_path`]. Keeping
//! the helpers there means a reader following a blob id to its file ends up
//! at the same module whether the caller is the on-disk backend, a test, or
//! an upgrade tool.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use uuid::Uuid;

use super::BlobError;
use super::{BlobAccount, BlobBackend};
use crate::api::jmap::blob_path;
use crate::directory_store::AccountId;

pub(super) mod fill;
mod purge;

/// `Send + Sync` future alias specific to this module, kept narrow so the
/// trait surface in `blob_backend.rs` does not grow boilerplate. Uses
/// `'static` because the `BlobBackend` methods take borrowed args that get
/// cloned into the `Arc<Inner>`-style state owned by the future; matches the
/// pattern `OvhProvider::upsert` uses.
type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, BlobError>> + Send + 'a>>;

/// Internal state shared by every async call. Cloned into the `async move`
/// block so the future owns everything it needs (matching the
/// `OvhProvider::upsert` pattern: cheap inner state, `&self` only borrows
/// while it is alive).
struct Inner {
	data_dir: PathBuf,
	/// Set when the server stops, for the pass that runs off the runtime.
	stop: Arc<AtomicBool>,
	/// Set when the accounts could not be read whole: the ownership pass
	/// then replaces no marker.
	keep_markers: AtomicBool,
}

/// The on-disk blob store.
///
/// A payload lives under `<data_dir>/blobs/accounts/<account>/ab/cd/<id>`
/// (sharded by the tail of the id). Reads for an account look in its
/// partition, then in the shared pool (`blobs/ab/cd/<id>`, then the flat
/// `blobs/<id>`) older versions wrote; writes always go to the partition.
pub struct FsBackend {
	inner: Arc<Inner>,
}

impl FsBackend {
	/// Build a backend rooted at `data_dir`. The directory is not created
	/// here; the first write does it, mirroring what the upload handler used
	/// to do (the `dirs::create_dir_all` call before `write`).
	pub fn new(data_dir: PathBuf) -> Self {
		FsBackend {
			inner: Arc::new(Inner {
				data_dir,
				stop: Arc::default(),
				keep_markers: AtomicBool::new(false),
			}),
		}
	}
}

impl FsBackend {
	/// Record the identifier of each account in the shared blobs that name it
	/// by `.owner` and in its partition when the partition has no marker. A
	/// record that already names an identifier is left as it is. See
	/// [`BlobBackend::fill_account_ids`]. The pass reads the whole pool, so it
	/// runs off the async runtime.
	pub async fn fill_account_ids(
		&self,
		accounts: &[(String, AccountId)],
	) -> Result<u64, BlobError> {
		let data_dir = self.inner.data_dir.clone();
		let stop = Arc::clone(&self.inner.stop);
		let whole = !self.inner.keep_markers.load(Ordering::Relaxed);
		let accounts = accounts.to_vec();
		tokio::task::spawn_blocking(move || fill::run(&data_dir, &accounts, whole, &stop))
			.await
			.map_err(|error| BlobError::Io(std::io::Error::other(error)))?
			.map_err(BlobError::Io)
	}
}

/// Read the payload or sidecar at `path`: `None` when it is not there.
fn read_optional(path: &Path) -> std::io::Result<Option<Vec<u8>>> {
	let name = path.file_name().and_then(|name| name.to_str());
	let read = match name.and_then(super::record_cap) {
		Some(cap) => blob_path::read_record(path, cap),
		None => std::fs::read(path),
	};
	match read {
		Ok(bytes) => Ok(Some(bytes)),
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
		Err(error) => Err(error),
	}
}

/// Remove the file at `path`; a file that is not there is removed already.
fn remove_optional(path: &Path) -> std::io::Result<()> {
	match std::fs::remove_file(path) {
		Ok(()) => Ok(()),
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
		Err(error) => Err(error),
	}
}

/// The error a write into a partition that belongs to another account gets.
fn foreign_partition() -> BlobError {
	BlobError::Io(std::io::Error::new(
		std::io::ErrorKind::PermissionDenied,
		"the blob partition belongs to another account",
	))
}

impl BlobBackend for FsBackend {
	fn get(
		&self,
		account: &BlobAccount,
		id: Uuid,
		suffix: &str,
	) -> BoxFuture<'static, Option<Vec<u8>>> {
		let account = account.clone();
		let suffix = suffix.to_string();
		let inner = self.inner.clone();
		Box::pin(async move {
			// The account's partition first, when it is the account's. A
			// partition that records another account's identifier holds blobs
			// that are not this account's, and is not read.
			if blob_path::partition_of(&inner.data_dir, &account)?.is_ours() {
				let partitioned = blob_path::account_path(&inner.data_dir, &account, id, &suffix)?;
				if let Some(bytes) = read_optional(&partitioned)? {
					return Ok(Some(bytes));
				}
			}
			// Then the shared pool an older version wrote. The partition marker
			// does not decide for it: each shared blob is checked on its own
			// records, and one that they do not give to this account answers
			// as absent.
			// Whose it is comes first, so that nothing of a file that is not
			// this account's is read. The record sits beside the payload,
			// whichever file was asked for.
			let payload = blob_path::read_path(&inner.data_dir, id, "");
			if !blob_path::shared_is_ours(&inner.data_dir, &payload, id, &account)? {
				return Ok(None);
			}
			read_optional(&blob_path::read_path(&inner.data_dir, id, &suffix))
				.map_err(BlobError::Io)
		})
	}

	fn put(
		&self,
		account: &BlobAccount,
		id: Uuid,
		suffix: &str,
		bytes: &[u8],
	) -> BoxFuture<'static, ()> {
		let account = account.clone();
		let suffix = suffix.to_string();
		let payload = bytes.to_vec();
		let inner = self.inner.clone();
		Box::pin(async move {
			// The partition records the account it belongs to, so that the
			// account that takes the name later does not read what this one
			// wrote. One that records another account is not written into.
			if !blob_path::claim_partition(&inner.data_dir, &account)? {
				return Err(foreign_partition());
			}
			// Always into the account's partition: writing to the shared
			// pool would put the blob back where every account's name can
			// reach it, held back only by its sidecar.
			let path = blob_path::account_path(&inner.data_dir, &account, id, &suffix)?;
			// The partition and the two shards above the file, outermost
			// first: each call pins the mode of the last directory it names,
			// so one an older version left looser is tightened too.
			let root = blob_path::private_root(&inner.data_dir)?;
			let above: Vec<_> = path.ancestors().skip(1).take(3).collect();
			for directory in above.into_iter().rev() {
				crate::storage::create_private_dir(&root, directory)?;
			}
			crate::storage::write_secret(&path, &payload)?;
			Ok(())
		})
	}

	fn delete(&self, account: &BlobAccount, id: Uuid, suffix: &str) -> BoxFuture<'static, ()> {
		let account = account.clone();
		let suffix = suffix.to_string();
		let inner = self.inner.clone();
		Box::pin(async move {
			// The account's own partition is cleared only when it is the
			// account's. The shared copies are removed one by one, and a copy
			// that its records do not give to this account is left as it is:
			// the answer `get` gives for it is that the blob is not there.
			if blob_path::partition_of(&inner.data_dir, &account)?.is_ours() {
				let partitioned = blob_path::account_path(&inner.data_dir, &account, id, &suffix)?;
				remove_optional(&partitioned)?;
			}
			// The sharded and flat locations of the shared pool, so a stale
			// older copy cannot shadow the deletion.
			let payload = blob_path::read_path(&inner.data_dir, id, "");
			if blob_path::shared_is_ours(&inner.data_dir, &payload, id, &account)? {
				let sharded = blob_path::write_path(&inner.data_dir, id, &suffix);
				let flat = blob_path::blob_root(&inner.data_dir).join(format!("{id}{suffix}"));
				remove_optional(&sharded)?;
				remove_optional(&flat)?;
			}
			Ok(())
		})
	}

	fn list(&self) -> BoxFuture<'static, Vec<Uuid>> {
		let inner = self.inner.clone();
		Box::pin(async move {
			let walked = blob_path::walk(&inner.data_dir);
			Ok(walked.into_iter().map(|(id, _)| id).collect())
		})
	}

	fn check_usable(&self) -> BoxFuture<'static, ()> {
		let inner = self.inner.clone();
		Box::pin(async move {
			// A store never written to has no folder yet: that is a store
			// that can be listed. Anything else that stops the folder from
			// being read is what `list` and `purge_account` would hit.
			match std::fs::read_dir(blob_path::blob_root(&inner.data_dir)) {
				Ok(_) => Ok(()),
				Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
				Err(error) => Err(BlobError::Io(error)),
			}
		})
	}

	fn purge_account(&self, account: &BlobAccount) -> BoxFuture<'static, u64> {
		let account = account.clone();
		let inner = self.inner.clone();
		Box::pin(async move { purge::account(&inner.data_dir, &account).map_err(BlobError::Io) })
	}

	fn fill_account_ids<'a>(&'a self, accounts: &'a [(String, AccountId)]) -> BoxFuture<'a, u64> {
		Box::pin(async move { self.fill_account_ids(accounts).await })
	}

	fn keep_markers(&self) {
		self.inner.keep_markers.store(true, Ordering::Relaxed);
	}

	fn stop_passes(&self) {
		self.inner.stop.store(true, Ordering::Relaxed);
	}
}
