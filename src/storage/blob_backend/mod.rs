//! Pluggable blob storage. The trait [`BlobBackend`] hides where a blob lives
//! — the local filesystem under `<data_dir>/blobs/` (the default), or an S3
//! bucket when the operator opts in through `[storage.blobs]`.
//!
//! The trait takes a `Uuid` and a `suffix` rather than a `&str`, mirroring
//! [`crate::api::jmap::blob_path`]: a path the type refuses to build from
//! anything but a parsed UUID is a path an arbitrary caller cannot trick into
//! escaping the blob root. The S3 backend encodes the same id in the object
//! key, so the same guard applies on the remote side.
//!
//! The two implementations keep the historical default behaviour intact:
//!
//! - `FsBackend` keeps one partition per account
//!   (`blobs/accounts/<account>/ab/cd/<id>`) and still reads the shared pool
//!   older versions wrote (`blobs/ab/cd/<id>`, then the flat layout), behind
//!   the trait so the upload / download / quota / reclaim code paths no
//!   longer know it is touching a disk.
//! - `S3Backend` does the four verbs an S3 bucket needs — `PutObject`,
//!   `GetObject`, `DeleteObject`, `ListObjectsV2` — over HTTPS, with SigV4
//!   signed by hand (the AWS SDK is a tree of dependencies for four HTTP
//!   calls; SigV4 is small enough that owning it is cheaper than not).

mod fs_backend;
mod s3_backend;
mod sigv4;

pub use fs_backend::FsBackend;
pub use s3_backend::S3Backend;
#[cfg(test)]
pub(crate) use s3_backend::limits::Limits as S3Limits;

use std::collections::BTreeSet;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};

use uuid::Uuid;

use crate::directory_store::AccountId;
use crate::storage::lock::FileLock;

/// Type-erased future returned by every [`BlobBackend`] method. Mirrors the
/// pattern [`crate::dns::provider`] uses for DNS providers: object-safe,
/// `Send + Sync`, and the lifetime of the borrow lets the implementation
/// borrow from `&self`.
type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, BlobError>> + Send + 'a>>;

/// Everything a [`BlobBackend`] can fail at.
#[derive(Debug, thiserror::Error)]
pub enum BlobError {
	/// Filesystem operation failed (the `FsBackend` path).
	#[error("blob filesystem error: {0}")]
	Io(#[from] std::io::Error),
	/// The remote backend returned an HTTP 401 or 403. Translated to a
	/// distinct variant so a caller can tell "the bucket is locked" from
	/// "the object does not exist"; the upload handler reports a 5xx rather
	/// than a 404 in this case, which is what an operator chasing a wrong
	/// credential actually wants.
	#[error("blob storage authentication failed")]
	Auth,
	/// Any other error from the remote backend: transport-level, non-2xx
	/// status we did not classify, or a body we could not parse. The message
	/// is intentionally low-detail so it does not leak bucket policy or
	/// signed headers into operator-facing logs.
	#[error("blob storage error: {0}")]
	Remote(String),
}

/// One blob a remote store holds for an account, as its listing shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteBlob {
	/// The id of the blob.
	pub id: Uuid,
	/// Bytes of the payload and of its `.type` and `.owner` sidecars.
	pub bytes: u64,
	/// When the payload was last written, or a sidecar when the payload is
	/// gone, in seconds since the Unix epoch; `None` when the store does not
	/// say.
	pub modified: Option<u64>,
}

/// The longest marker read: an identifier, a newline, and room to spare.
pub(crate) const MAX_MARKER: u64 = 128;

/// The longest `.owner` record compared: it holds an account name, which is one
/// directory name and so far shorter.
pub(crate) const MAX_OWNER: u64 = 1024;

/// The most a record stored under `name`, a key or a file name, is compared
/// against: `.owner`, `.owner-id` and the partition marker. `None` for every
/// other object. A reader takes one byte more than this, so that a longer
/// record is still told apart, and nothing past it.
pub(crate) fn record_cap(name: &str) -> Option<u64> {
	use crate::api::jmap::blob_path::{OWNER_ID_SUFFIX, PARTITION_ID};
	if name.ends_with(".owner") {
		Some(MAX_OWNER)
	} else if name.ends_with(OWNER_ID_SUFFIX) || name.ends_with(PARTITION_ID) {
		Some(MAX_MARKER)
	} else {
		None
	}
}

/// Read the identifier of a marker or of an owner sidecar from its bytes: an
/// identifier, optionally followed by a newline, at most [`MAX_MARKER`] bytes.
/// Both backends read their markers through this, so they refuse the same
/// things: a text that is not UTF-8, a longer one, and one that does not hold
/// an identifier.
pub(crate) fn parse_marker(bytes: &[u8]) -> Result<AccountId, &'static str> {
	if bytes.len() as u64 > MAX_MARKER {
		return Err("the marker is longer than a marker");
	}
	let text = std::str::from_utf8(bytes).map_err(|_| "the marker is not text")?;
	text.trim()
		.parse::<AccountId>()
		.map_err(|_| "the marker records no account identifier")
}

/// The account partition a blob lives in.
///
/// Built only from a name that passes the same check the mailbox storage
/// applies to account directories ([`crate::util::path_component::AccountName`]):
/// one plain path component, never `.` or `..`, no separator or control
/// character. A backend joins it into a path (or an object key) only
/// through this type, so a request cannot steer a blob outside its
/// account's partition.
///
/// The partition also carries the identifier of the account that owns it,
/// when the account holds one. The directory the partition is named after is
/// the account's name and stays it: the identifier travels beside the name,
/// so no blob moves and no file under the data directory changes shape. A
/// partition that records another identifier belongs to another account and
/// is neither read nor written, and neither is one that records an identifier
/// while the account has none to compare it with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobAccount(String, Option<crate::directory_store::AccountId>);

impl BlobAccount {
	/// Validate `name` as an account partition, `None` when it is not one
	/// plain path component. The identifier is not known here, so only a
	/// partition that records none is the account's.
	pub fn new(name: &str) -> Option<Self> {
		Self::new_with_id(name, None)
	}

	/// [`Self::new`] with the identifier the account holds now, beside its
	/// name.
	pub fn new_with_id(name: &str, id: Option<crate::directory_store::AccountId>) -> Option<Self> {
		crate::util::path_component::AccountName::new(name).ok()?;
		Some(Self(name.to_string(), id))
	}

	/// The validated account name.
	pub fn as_str(&self) -> &str {
		&self.0
	}

	/// The identifier of the account the partition belongs to, when the
	/// caller knows it.
	pub fn id(&self) -> Option<crate::directory_store::AccountId> {
		self.1
	}

	/// Say in the log that the account was refused a partition that records an
	/// identifier because it has none to compare with it, so that an operator
	/// can see why the identifiers were not assigned. It is a warning once for
	/// each account, and a debug line after that.
	pub(crate) fn log_refused_without_id(&self) {
		let account = crate::log_id::account(self.as_str());
		if first_refusal(self.as_str()) {
			tracing::warn!(
				%account,
				"blob partition refused: it records an account identifier and this \
				 account has none yet; check why the identifiers were not assigned"
			);
		} else {
			tracing::debug!(%account, "blob partition refused again: no identifier yet");
		}
	}
}

/// The most accounts remembered as already warned about.
const REFUSED_MAX: usize = 4096;

/// The accounts already warned about.
static REFUSED: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

/// Record that `name` was reported as refused, and return whether this is the
/// first time.
fn first_refusal(name: &str) -> bool {
	let mut refused = REFUSED.lock().unwrap_or_else(PoisonError::into_inner);
	if refused.len() >= REFUSED_MAX && !refused.contains(name) {
		let _ = refused.pop_first();
	}
	refused.insert(name.to_string())
}

/// What callers can do with a blob store. The methods that reach the store are
/// `async`.
///
/// Every blob belongs to one account. New blobs are written into that
/// account's partition; reads look there first and then in the shared pool
/// older versions wrote, where the `.owner` sidecar is what ties a blob to
/// its account. A blob in one account's partition is never found under
/// another account's name.
///
/// `list` returns just the ids whose **payload** is present, in every
/// partition and in the shared pool. Sidecars alone are not listed; the
/// caller that needs them asks for them by id.
pub trait BlobBackend: Send + Sync {
	/// Fetch the bytes for `(account, id, suffix)`. `None` means absent (the
	/// same answer a fresh disk would give); `Err(BlobError)` includes
	/// `Auth`, which the [`crate::storage::BlobError::Auth`] variant carries.
	fn get(&self, account: &BlobAccount, id: Uuid, suffix: &str) -> BoxFuture<'_, Option<Vec<u8>>>;
	/// Write the payload (or sidecar) into the account's partition.
	/// Idempotent: re-writing overwrites.
	fn put(&self, account: &BlobAccount, id: Uuid, suffix: &str, bytes: &[u8])
	-> BoxFuture<'_, ()>;
	/// Remove the payload (or sidecar) from the account's partition and from
	/// the shared pool. Idempotent: removing something absent is `Ok(())`.
	fn delete(&self, account: &BlobAccount, id: Uuid, suffix: &str) -> BoxFuture<'_, ()>;
	/// Every payload id currently stored, in unspecified order.
	fn list(&self) -> BoxFuture<'_, Vec<Uuid>>;
	/// Whether the store can be listed right now. The removal of an account
	/// asks before it destroys anything, so that a store that does not answer
	/// stops the removal with the account untouched; a store that cannot be
	/// listed is an error here, as it would be in `purge_account`.
	///
	/// The default says yes: a backend that cannot tell is tried at the purge
	/// rather than refusing every removal.
	fn check_usable(&self) -> BoxFuture<'_, ()> {
		Box::pin(async { Ok(()) })
	}
	/// Delete everything `account` owns: its partition, and the blobs of the
	/// shared pool older versions wrote whose `.owner` sidecar names it, with
	/// their `.type` and `.owner` sidecars. This is what the removal of an
	/// account does, so that an account created later with the same name does
	/// not read what its predecessor stored. Returns the number of payloads
	/// deleted. Anything that cannot be listed, read or deleted is an error,
	/// never a smaller count: a walk that failed is not an empty store.
	///
	/// The default refuses, so a backend that does not say how to purge
	/// cannot be taken for one that did.
	fn purge_account(&self, _account: &BlobAccount) -> BoxFuture<'_, u64> {
		Box::pin(async {
			Err(BlobError::Remote(
				"this blob backend cannot purge an account".to_string(),
			))
		})
	}
	/// Remove the marker of the partition of `account`, and its empty
	/// directories, when the marker records the identifier of `account` and
	/// no payload is left. Another marker, any payload, and any error of the
	/// look removes nothing. Never removes blobs.
	fn release_empty(&self, _account: &BlobAccount) -> BoxFuture<'_, ()> {
		Box::pin(async { Ok(()) })
	}
	/// `purge_account` with `guard` held until the purge has ended. A backend
	/// whose purge runs on a thread that cannot be cancelled moves the guard
	/// into that thread, so the guard outlives a caller that gives up. The
	/// default holds it in the future, which ends with the caller.
	fn purge_account_guarded<'a>(
		&'a self,
		account: &'a BlobAccount,
		guard: Arc<FileLock>,
	) -> BoxFuture<'a, u64> {
		Box::pin(async move {
			let _guard = guard;
			self.purge_account(account).await
		})
	}
	/// Record the identifier of the account that holds each name now in the
	/// blobs of the shared pool and in the partitions that have none yet. A
	/// record that already names an identifier is never overwritten, and a
	/// second run after a complete one writes nothing. Returns the number of
	/// records written.
	///
	/// The default refuses, so a backend that does not record identifiers is
	/// not taken for one that did.
	fn fill_account_ids<'a>(&'a self, _accounts: &'a [(String, AccountId)]) -> BoxFuture<'a, u64> {
		Box::pin(async {
			Err(BlobError::Io(std::io::Error::new(
				std::io::ErrorKind::Unsupported,
				"this blob backend cannot record account identifiers",
			)))
		})
	}
	/// Ask a running ownership pass to end. A pass that waits on the network
	/// ends with its task; one that runs off the runtime looks for this.
	fn stop_passes(&self) {}

	/// Tell the ownership pass that the accounts it gets are not every
	/// account: it then replaces no marker.
	fn keep_markers(&self) {}
	/// What the ownership pass asks before it replaces a marker. Without it,
	/// the accounts the pass was given have the only say.
	fn confirm_retired(&self, _check: std::sync::Arc<RetiredCheck>) {}
	/// Whether the blobs live outside the data directory, so that their size
	/// cannot be read from the local folders and is kept in a ledger.
	fn keeps_remotely(&self) -> bool {
		false
	}
	/// The blobs of the partition of `account`, with their sizes and dates.
	/// Only a backend that [`BlobBackend::keeps_remotely`] answers this; a
	/// listing that fails is an error, never a shorter list.
	fn account_blobs(&self, _account: &BlobAccount) -> BoxFuture<'_, Vec<RemoteBlob>> {
		Box::pin(async {
			Err(BlobError::Remote(
				"this blob backend cannot list an account".to_string(),
			))
		})
	}
}

/// Build the backend the operator configured, defaulting to `FsBackend`
/// against `data_dir` when no `[storage.blobs]` section is present. The
/// returned trait object is `Send + Sync` so it can live on `ApiState`.
///
/// `S3Backend` requires credentials; a config that names `s3` but resolves
/// to no secret fails closed at construction rather than at the first
/// request, matching the rest of the crate.
pub fn build(
	data_dir: &std::path::Path,
	cfg: Option<&crate::config::BlobBackendConfig>,
) -> std::io::Result<std::sync::Arc<dyn BlobBackend>> {
	match cfg {
		None => Ok(std::sync::Arc::new(FsBackend::new(data_dir.to_path_buf()))),
		Some(crate::config::BlobBackendConfig::Fs) => {
			Ok(std::sync::Arc::new(FsBackend::new(data_dir.to_path_buf())))
		}
		Some(crate::config::BlobBackendConfig::S3(s3_cfg)) => {
			let secret = s3_cfg.resolve_secret()?;
			let backend = S3Backend::new(
				s3_cfg.endpoint.clone(),
				s3_cfg.bucket.clone(),
				s3_cfg.region.clone(),
				s3_cfg.access_key_id.clone(),
				secret,
			);
			Ok(std::sync::Arc::new(backend))
		}
	}
}

/// The ownership pass in the background. Dropping it stops the pass, so the
/// server holds it for as long as it serves.
pub struct OwnershipFill {
	backend: std::sync::Arc<dyn BlobBackend>,
	task: tokio::task::JoinHandle<()>,
}

impl Drop for OwnershipFill {
	fn drop(&mut self) {
		self.backend.stop_passes();
		self.task.abort();
	}
}

/// Whether, at the moment of the call, no account holds `retired` and `name`
/// still holds `present`.
pub type RetiredCheck = dyn Fn(&str, AccountId, AccountId) -> bool + Send + Sync;

/// Ask `check` about the marker of `account` that records `retired`. Without
/// one, the accounts the pass was given have already answered.
fn confirmed(check: Option<&RetiredCheck>, account: &BlobAccount, retired: AccountId) -> bool {
	check.is_none_or(|check| {
		account
			.id()
			.is_some_and(|present| check(account.as_str(), retired, present))
	})
}

/// The line an ownership pass leaves for a partition whose marker names
/// another identifier than that of the present holder of its name, and that
/// it does not replace.
fn warn_kept(account: &BlobAccount) {
	tracing::warn!(
		partition = %crate::log_id::account(account.as_str()),
		"a blob partition records another account; the present holder of the name cannot read it or upload into it"
	);
}

/// The one line an ownership pass leaves for the entries it went past.
fn warn_skipped(skipped: u64) {
	if skipped > 0 {
		tracing::warn!(
			skipped,
			"blob ownership entries could not be recorded; they are tried again at the next start"
		);
	}
}

/// Start the ownership fill of the configured store in the background, after
/// the listeners are up. It never delays or prevents the start: a store that
/// cannot be opened, or a fill that fails, is logged and the next start tries
/// again. The log names no object, only counts, kinds of failure and, for a
/// partition that records another account, the pseudonym of its name.
/// `whole` says that `accounts` are every account: without it no marker is
/// replaced. `check` is asked before each replacement, since accounts can be
/// created while the pass runs.
pub fn spawn_ownership_fill(
	data_dir: &std::path::Path,
	cfg: Option<&crate::config::BlobBackendConfig>,
	accounts: Vec<(String, AccountId)>,
	whole: bool,
	check: std::sync::Arc<RetiredCheck>,
) -> Option<OwnershipFill> {
	let backend = match build(data_dir, cfg) {
		Ok(backend) => backend,
		Err(error) => {
			tracing::error!(
				reason = %error.kind(),
				"the blob store could not be opened for the ownership pass; it runs again at the next start"
			);
			return None;
		}
	};
	if !whole {
		backend.keep_markers();
	}
	backend.confirm_retired(check);
	let filling = std::sync::Arc::clone(&backend);
	let task = tokio::spawn(async move {
		match filling.fill_account_ids(&accounts).await {
			Ok(filled) => tracing::info!(filled, "blob ownership records written"),
			Err(error) => {
				let reason = match &error {
					BlobError::Io(error) => error.kind().to_string(),
					BlobError::Auth => "authentication failed".to_string(),
					BlobError::Remote(_) => "the store could not be read or written".to_string(),
				};
				tracing::error!(
					reason = %reason,
					"the blob ownership pass stopped; it runs again at the next start"
				);
			}
		}
	});
	Some(OwnershipFill { backend, task })
}

#[cfg(test)]
mod tests;
