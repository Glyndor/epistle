//! Recording the identifier of each account in the bucket that predates it:
//! the `.owner-id` object of a shared blob, and the marker object of a
//! partition that has none. Nothing is moved and no payload changes. A second
//! pass after a complete one writes nothing, and a pass may run while objects
//! are read and written.
//!
//! One record that names an identifier is replaced: the marker of a partition
//! with no payload, when no account holds the identifier it names, gets that
//! of the present holder of the name. An account removal takes its marker
//! away, so this is only for what a race or a cut left behind. An upload is
//! refused until then.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use uuid::Uuid;

use super::purge::{current_name, listed_owner, shared_stem};
use super::{BlobAccount, BlobError, Inner, S3Backend};
use crate::api::jmap::blob_path::OWNER_ID_SUFFIX;
use crate::directory_store::AccountId;
use crate::storage::blob_backend::{RetiredCheck, confirmed};

impl S3Backend {
	/// Give the partition of `account` its marker, when it has none and still
	/// holds a payload, and say whether a marker was written. A marker that
	/// names another identifier is replaced when the partition holds no
	/// payload and that identifier is not in `live`, the identifiers of every
	/// account; `None` when they could not be read whole. `check` is asked
	/// again right before. Otherwise it is left alone and the partition is
	/// named in a warning.
	async fn claim_listed(
		inner: &Arc<Inner>,
		account: &BlobAccount,
		live: Option<&HashSet<AccountId>>,
		check: Option<&RetiredCheck>,
	) -> Result<bool, BlobError> {
		match Self::partition_id(inner, account).await? {
			None => Ok(Self::holds_payload(inner, account).await?
				&& Self::claim_partition(inner, account).await?),
			Some(standing) if Some(standing) == account.id() => Ok(false),
			Some(standing) => {
				let retired = live.is_some_and(|live| !live.contains(&standing))
					&& !Self::holds_payload(inner, account).await?
					&& confirmed(check, account, standing);
				if !retired {
					crate::storage::blob_backend::warn_kept(account);
					return Ok(false);
				}
				crate::pause::at("blob_marker_checked", &inner.endpoint);
				let replaced = Self::replace_marker(inner, account, standing).await?;
				if !replaced {
					crate::storage::blob_backend::warn_kept(account);
				}
				Ok(replaced)
			}
		}
	}

	/// Give the partition of `account` its identifier in place of `retired`,
	/// and say whether it did. The marker is read again right before the write,
	/// and is replaced only while it still records `retired`.
	///
	/// The steps, in order: the marker is set to a fresh identifier that no
	/// account holds, so that from then on every put is refused or takes its
	/// payload back; the partition is then looked at for a payload. A payload
	/// there is the former holder's, so `retired` is written back and the answer
	/// is `false`. When the look fails, `retired` is written back and the error
	/// is returned. Otherwise the identifier of the account is written. A stop
	/// after the first step leaves a marker that nobody holds and no payload:
	/// the next pass treats it as retired and finishes the handover.
	pub(super) async fn replace_marker(
		inner: &Arc<Inner>,
		account: &BlobAccount,
		retired: AccountId,
	) -> Result<bool, BlobError> {
		let Some(id) = account.id() else {
			return Ok(false);
		};
		if Self::partition_id(inner, account).await? != Some(retired) {
			return Ok(false);
		}
		Self::put_marker(inner, account, AccountId::new()).await?;
		crate::pause::at("blob_marker_replaced", &inner.endpoint);
		match Self::holds_payload(inner, account).await {
			Ok(true) => {
				Self::put_marker(inner, account, retired).await?;
				Ok(false)
			}
			Ok(false) => {
				Self::put_marker(inner, account, id).await?;
				Ok(true)
			}
			Err(error) => {
				let _ = Self::put_marker(inner, account, retired).await;
				Err(error)
			}
		}
	}

	/// Give the shared object stored as `blob` its `.owner-id` object, when it
	/// has none and its `.owner` object names one of `holders`, and say whether
	/// the record stays.
	async fn record_listed(
		inner: &Arc<Inner>,
		blob: &str,
		holders: &HashMap<&str, AccountId>,
	) -> Result<bool, BlobError> {
		let Some(owner) = Self::get_key(Arc::clone(inner), format!("{blob}.owner")).await? else {
			return Ok(false);
		};
		let Some(holder) = std::str::from_utf8(&owner)
			.ok()
			.and_then(|name| holders.get(name))
		else {
			return Ok(false);
		};
		if Self::shared_owner_id(inner, blob).await?.is_some() {
			return Ok(false);
		}
		let sidecar = format!("{blob}{OWNER_ID_SUFFIX}");
		Self::put_key(
			Arc::clone(inner),
			sidecar.clone(),
			format!("{holder}\n").into_bytes(),
		)
		.await?;
		// A purge removes the payload before this record, so one that ran
		// beside the write either removes the record itself or has removed
		// the payload by now: the record is then taken back.
		if !Self::has_key(Arc::clone(inner), blob.to_owned()).await? {
			Self::delete_key(Arc::clone(inner), sidecar).await?;
			return Ok(false);
		}
		Ok(true)
	}

	/// The error that ends a pass once the server is stopping.
	fn check_running(&self) -> Result<(), BlobError> {
		if self.stop.load(Ordering::Relaxed) {
			return Err(BlobError::Io(std::io::ErrorKind::Interrupted.into()));
		}
		Ok(())
	}

	/// Count what became of one entry. A failure is counted and passed over,
	/// unless the bucket cannot be listed either, which ends the pass.
	async fn tally(
		inner: &Inner,
		entry: Result<bool, BlobError>,
		written: &mut u64,
		skipped: &mut u64,
	) -> Result<(), BlobError> {
		match entry {
			Ok(recorded) => *written += u64::from(recorded),
			Err(_) => {
				Self::probe(inner).await?;
				*skipped += 1;
			}
		}
		Ok(())
	}

	/// Record what the accounts hold now. The keys are listed once, within the
	/// limits of the backend, and a failed listing ends the pass with its error.
	/// An entry that cannot be recorded is skipped and counted in one warning,
	/// so that it does not keep the ones after it from being recorded. Returns
	/// how many records were written.
	///
	/// The pass ends at the end of the listing or when it is told to stop. It
	/// has no time budget, on purpose: it runs in the background, holds nothing
	/// a request waits for, and each of its requests has its own limit. A
	/// budget would leave the last entries of a large store never reached. A
	/// pass begun again sends no request for a shared blob that already has
	/// its `.owner-id`.
	pub async fn fill_account_ids(
		&self,
		accounts: &[(String, AccountId)],
	) -> Result<u64, BlobError> {
		let inner = Arc::clone(&self.inner);
		// An older release stored its objects under the bucket name; they are
		// read by the name they have without it.
		let legacy = Self::legacy_key(&inner, "");
		let listed = Self::list_keys(&inner, |key| {
			let key = current_name(&legacy, key);
			key.starts_with("accounts/")
				|| shared_stem(key).is_some()
				|| key
					.strip_suffix(OWNER_ID_SUFFIX)
					.is_some_and(|stem| Uuid::parse_str(stem).is_ok())
		})
		.await?;
		let keys: BTreeSet<&str> = listed
			.iter()
			.map(|key| current_name(&legacy, key))
			.collect();
		let (mut written, mut skipped) = (0u64, 0u64);
		let whole = !self.keep_markers.load(Ordering::Relaxed);
		let live: HashSet<AccountId> = accounts.iter().map(|(_, id)| *id).collect();
		let partitions: BTreeSet<&str> = keys
			.iter()
			.filter_map(|key| key.strip_prefix("accounts/"))
			.filter_map(|rest| rest.split('/').next())
			.collect();
		let claims: Vec<BlobAccount> = accounts
			.iter()
			.filter(|(name, _)| partitions.contains(name.as_str()))
			.filter_map(|(name, id)| BlobAccount::new_with_id(name, Some(*id)))
			.collect();
		let recorded: HashSet<&str> = listed
			.iter()
			.filter_map(|key| key.strip_suffix(OWNER_ID_SUFFIX))
			.collect();
		// Each listed `.owner` speaks for the blob of its own location, and
		// the record is written beside it.
		let blobs: Vec<String> = listed
			.iter()
			.filter_map(|key| listed_owner(&legacy, key))
			.map(|(prefix, stem)| format!("{prefix}{stem}"))
			.filter(|blob| !recorded.contains(blob.as_str()))
			.collect();
		for account in &claims {
			self.check_running()?;
			let live = whole.then_some(&live);
			let check = self.check.get().map(Arc::as_ref);
			let entry = Self::claim_listed(&inner, account, live, check).await;
			Self::tally(&inner, entry, &mut written, &mut skipped).await?;
		}
		let holders: HashMap<&str, AccountId> = accounts
			.iter()
			.map(|(name, id)| (name.as_str(), *id))
			.collect();
		for blob in &blobs {
			self.check_running()?;
			let entry = Self::record_listed(&inner, blob, &holders).await;
			Self::tally(&inner, entry, &mut written, &mut skipped).await?;
		}
		crate::storage::blob_backend::warn_skipped(skipped);
		Ok(written)
	}
}
