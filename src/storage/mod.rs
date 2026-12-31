//! Message storage.
//!
//! Messages are stored as individual RFC 5322 files plus a JSON envelope
//! sidecar, written crash-safely (write to a temporary file, fsync, rename).
//! An embedded index and the account/mailbox model build on top of this
//! spool; PostgreSQL stays an option for deployments that need it, but the
//! default install must work with zero external services.

pub(crate) mod access_list;
pub(crate) mod audit_log;
pub(crate) mod blob_backend;
pub(crate) mod blob_usage;
pub mod correspondents;
mod crypto;
mod delivery;
pub mod delivery_log;
pub(crate) mod lock;
#[cfg(test)]
mod lock_order;
pub(crate) mod locked;
pub(crate) mod owner;
mod private_dir;
pub mod rekey;
mod routing;
pub(crate) mod save_sent;
mod spool;
mod staging;
mod temporaries;
pub mod undo;
pub(crate) mod unparsable;
pub(crate) mod unshared;
pub(crate) mod vacation_markers;
pub mod vacation_store;

// KEY_LEN, MAGIC and OVERHEAD are re-exported because the public docs of the
// items above already describe the contract in terms of them: a key is
// "exactly KEY_LEN bytes", a file "carries MAGIC", a plaintext length is
// "file_len - OVERHEAD". They were pub inside a private module, so a reader
// could see the promise and not the value it refers to.
pub use blob_backend::{
	BlobAccount, BlobBackend, BlobError, FsBackend, RemoteBlob, S3Backend,
	build as build_blob_backend,
};
pub use correspondents::{CapOutcome, CorrespondentStore, Recorded};
pub use crypto::{
	AccountAddresses, CryptoAuthError, CryptoError, EnvelopeKind, KEY_LEN, KeyId, KeyOwner, MAGIC,
	MAGIC_V2, MAX_OVERHEAD, MessageCrypto, OVERHEAD, OVERHEAD_V2, TenantChoice,
	generate_key_base64, is_envelope, kind as envelope_kind,
};
pub use delivery::LocalDelivery;
pub use delivery_log::{DEFAULT_DELIVERY_LOG_DAYS, DeliveryLog, DeliveryOutcome, DeliveryRecord};

#[cfg(test)]
mod tests;
pub(crate) use delivery::sync_up_to;
pub(crate) use private_dir::create_private_dir;
pub use routing::{SplitDelivery, SrsSlot};
pub use save_sent::{
	Guard as SentGuard, SaveError as SentSaveError, SaveOutcome, SkipReason, first_message_id,
	store_copy as save_sent_copy,
};
pub use spool::leftovers::Leftover;
pub(crate) use spool::write_sync;
pub use spool::{
	Budget, Envelope, FsSpool, Listed, MOST_QUEUE_BYTES, PendingOutcome, RecipientState,
	RecipientStatus, SpoolEntry, StoreOptions,
};
pub use staging::sweep as sweep_staging;
pub use temporaries::{sweep as sweep_temporaries, sweep_at as sweep_temporaries_at};
pub use vacation_store::{
	MAX_BODY_BYTES, VacationSetting, clear as clear_vacation, read as read_vacation,
	write as write_vacation,
};

/// Whether a record whose stored identifier is `stored` (the text of its
/// `account_id` field, `None` when it has none) belongs to an account other
/// than the one that holds its name now, `holder`. Text that is present but is
/// not an identifier is foreign whatever the holder is: it is withheld, and is
/// never read as if no identifier had been stored. With no holder to compare
/// with, an identifier that parses is not foreign.
pub(crate) fn is_foreign(
	stored: Option<&str>,
	holder: Option<crate::directory_store::AccountId>,
) -> bool {
	match stored {
		None => false,
		Some(text) => match text.trim().parse::<crate::directory_store::AccountId>() {
			Ok(id) => !crate::directory_store::same_holder(Some(id), holder),
			Err(_) => true,
		},
	}
}

/// Atomically write `bytes` to `path` with owner-only (`0600`) permissions.
///
/// The file is created `O_EXCL` at `0600` from the start — never written at the
/// umask default and tightened afterwards — so a file holding secrets (account
/// TOTP/credential stores, corpus keys) is never briefly group- or
/// world-readable. The temp file lives in the same directory as `path` and
/// carries a UUID v7 suffix so two concurrent writers never share a name (the
/// older fixed `<file>.secret.tmp` name would let a second writer `unlink`
/// the first's temp mid-write). The temp is `fsync(2)`'d before the rename,
/// and the parent directory is `fsync(2)`'d afterwards so the rename survives
/// a power failure between the rename and a follow-up dirent write.
pub(crate) fn write_secret(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
	write_with_mode(path, bytes, 0o600)
}

#[cfg(test)]
thread_local! {
	/// When set, the next [`write_with_mode`] on this thread fails after its
	/// bytes are staged and before the rename, as a crash there would.
	pub(crate) static FAIL_NEXT_RENAME: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
thread_local! {
	/// When set to a file name, the next write of a file of that name on this
	/// thread fails to sync its directory, after the rename.
	pub(crate) static FAIL_DIR_SYNC_OF: std::cell::Cell<Option<&'static str>> =
		const { std::cell::Cell::new(None) };
}

/// The write is in place under its name and could not be made durable.
#[derive(Debug, thiserror::Error)]
#[error("the change is written and in force, but may not survive a power failure: {0}")]
struct NotSynced(std::io::Error);

/// Whether a failed write had already put the new content in place.
pub(crate) fn renamed(error: &std::io::Error) -> bool {
	error.get_ref().is_some_and(|inner| inner.is::<NotSynced>())
}

/// Atomically write `bytes` to `path` with the file mode the caller names.
///
/// The same shape as [`write_secret`], for the files that are not secrets: a
/// certificate chain is public and keeps `0644`. The staging file is created
/// `0600` and only widened to `mode` once its bytes are on disk, so the
/// content is never readable by another user while it is being written.
pub(crate) fn write_with_mode(
	path: &std::path::Path,
	bytes: &[u8],
	mode: u32,
) -> std::io::Result<()> {
	use std::io::Write;
	let parent = path
		.parent()
		.filter(|p| !p.as_os_str().is_empty())
		.unwrap_or(std::path::Path::new("."));
	let name = path
		.file_name()
		.and_then(|n| n.to_str())
		.unwrap_or("secret");
	let unique = uuid::Uuid::now_v7();
	let tmp = parent.join(format!(".{name}.{unique}.tmp"));
	let mut options = std::fs::OpenOptions::new();
	options.write(true).create_new(true);
	#[cfg(unix)]
	{
		use std::os::unix::fs::OpenOptionsExt;
		options.mode(0o600);
	}
	let mut file = options.open(&tmp)?;
	// From here on the temp exists: any failure before the rename lands
	// removes it, so a failed write never leaves a stray secret copy
	// beside the destination.
	let staged = file
		.write_all(bytes)
		.and_then(|()| file.sync_all())
		.and_then(|()| {
			#[cfg(unix)]
			{
				use std::os::unix::fs::PermissionsExt;
				file.set_permissions(std::fs::Permissions::from_mode(mode))?;
			}
			#[cfg(test)]
			{
				if FAIL_NEXT_RENAME.with(|fail| fail.replace(false)) {
					return Err(std::io::Error::other(
						"the injected failure before the rename",
					));
				}
			}
			drop(file);
			std::fs::rename(&tmp, path)
		});
	if let Err(error) = staged {
		let _ = std::fs::remove_file(&tmp);
		return Err(error);
	}
	// `fsync(2)` the parent directory so the rename survives a power
	// failure that hits the file but not the dirent write.
	let synced = std::fs::File::open(parent).and_then(|dir| dir.sync_all());
	#[cfg(test)]
	let synced = synced.and(FAIL_DIR_SYNC_OF.with(|fail| {
		if fail.get() != Some(name) {
			return Ok(());
		}
		fail.set(None);
		Err(std::io::Error::other(
			"the injected failure after the rename",
		))
	}));
	synced.map_err(|error| std::io::Error::new(error.kind(), NotSynced(error)))
}

/// Load a 32-byte per-instance key stored under `data_dir`/`name`, generating and
/// persisting a fresh key on first use. The file is written via
/// [`write_secret`] so it is `0600` from the start and survives a mid-write
/// crash: a partial file on disk is treated as absent and rewritten.
///
/// Used by the Bayesian corpus and SubjectPass to keep their symmetric keys
/// outside the database (so a DB compromise cannot reverse any HMAC they
/// produce) and outside the world (so an opportunistic file read does not
/// disclose them).
pub(crate) fn load_or_create_key_file(
	data_dir: &std::path::Path,
	name: &str,
) -> std::io::Result<[u8; 32]> {
	let path = data_dir.join(name);
	if let Ok(bytes) = std::fs::read(&path)
		&& bytes.len() == 32
	{
		let mut key = [0u8; 32];
		key.copy_from_slice(&bytes);
		return Ok(key);
	}
	use ring::rand::SecureRandom;
	let mut key = [0u8; 32];
	ring::rand::SystemRandom::new()
		.fill(&mut key)
		.map_err(|_| std::io::Error::other("rng failure"))?;
	std::fs::create_dir_all(data_dir)?;
	write_secret(&path, &key)?;
	Ok(key)
}
