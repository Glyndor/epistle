//! Remove an account and every dependent record on disk.
//!
//! `AccountStore::remove` (in `mod.rs`) only drops the dynamic-account
//! row from `accounts.toml` and rebuilds the in-memory directory. What
//! it leaves behind depends on the path the deletion follows:
//!
//! - the mailbox directory at `<data_dir>/accounts/<name>/` (INBOX
//!   `new/`, `folders/`, `.archive/`, `dav/`, `tmp/`);
//! - the ManageSieve scripts under the same directory;
//! - masked addresses owned by the account;
//! - app passwords on the account;
//! - the records of its second factor: recovery codes and the last accepted
//!   step (`second_factor.toml`);
//! - the per-account suppression list;
//! - queued outbound mail the account submitted;
//! - outbound mail the account still holds back by undo send;
//! - the refresh tokens granted to the account (`oauth_refresh.json`), found
//!   by its name and by its identifier;
//! - the retention rules written for it alone (`evidence/policy.json`);
//! - its blobs, in the partition of the account and in the shared pool older
//!   versions wrote, wherever the server keeps them (disk or bucket).
//!
//! The third class is the dangerous one: recreating the same name
//! inherits the previous user's mailbox. A data leak through an
//! ordinary admin operation.
//!
//! [`remove_account`] is the single entry point: it walks the footprint
//! in a deliberate order, validates `name` the same way the store
//! validates new names, refuses to follow symlinks, and reports a
//! per-record tally the audit log and the API response can render. The
//! queue policy covers both queues: the spooled messages and the ones
//! undo send is holding back, which go out later if they are left.
//!
//! What a removal clears is a list written by hand. The test in
//! `removal/tests/footprint.rs` finds the data files the source names in
//! literals and fails for one that is neither listed there as cleared nor
//! declared to hold nothing per account. Each cleared store names a test that
//! seeds its records and another account's, and looks at both after the
//! removal; the stores no literal names (directories, memory) are covered by
//! those tests alone.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use super::account_id::layout::{detached_of, drop_link, link_of_another};
use super::names::validate_name;
use super::{AccountId, AccountStore, DynamicAccount, StoreError, same_owner};
use crate::queue::SuppressionList;
use crate::storage::undo::UndoStore;
use crate::storage::{CorrespondentStore, FsSpool};
use crate::util::blocking::may_block;
use crate::util::path_component::{BY_ID, NAME_RECORD, account_entry, unlink_account};
use crate::util::path_containment::{contained, contained_child, contained_subdir};

/// What to do with the account's queued outbound mail when it is removed.
///
/// Discarding is opt-in only: the queue holds mail the user already
/// entrusted to the server, and dropping it silently is the worse
/// default. SCIM has no place for an explicit choice, so it passes
/// [`QueuePolicy::Drain`]; the management API requires the parameter.
///
/// The policy covers both queues: the messages already spooled and the
/// ones undo send is still holding back. A held message left behind
/// goes out at its release time, after the account is gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum QueuePolicy {
	/// Drop every queued message the account submitted. Spool files are removed; downstream retries do not see
	/// them again. The submissions undo send holds for the account are taken
	/// back, so none of them is delivered either.
	Discard,
	/// Leave the queued messages alone. They will be delivered under
	/// whatever address they carry; the bounce address for a recipient
	/// will be wrong (the account no longer exists), but the message
	/// itself is preserved until delivery gives up on it.
	Drain,
}

/// Per-record tallies from a [`remove_account`] call, for the audit
/// event and the API response. Every field is `Default`-derived so a
/// caller that bails out before a step still has zero counts to render.
#[derive(Debug, Default, Serialize)]
pub struct Removed {
	/// Number of files inside the account's mailbox directory that
	/// were removed (recursive count, including the directory itself
	/// and every regular file inside).
	pub mailbox_files: u64,
	/// Number of masked-address entries removed.
	pub masked_addresses: u32,
	/// Number of app passwords removed.
	pub app_passwords: u32,
	/// Number of per-account suppression entries removed.
	pub suppressed_addresses: u32,
	/// Number of correspondent markers removed. Tracks who the account
	/// has previously written to; clearing the markers is part of the
	/// account-removal footprint so a re-created account does not
	/// inherit yesterday's recipient list and slip the daily new-cap.
	pub correspondent_addresses: u32,
	/// Queued messages dropped because the queue policy was
	/// [`QueuePolicy::Discard`].
	pub queued_messages_discarded: u32,
	/// Queued messages left untouched because the queue policy was
	/// [`QueuePolicy::Drain`].
	pub queued_messages_left: u32,
	/// Whether the walk of the queue that follows the removal of the account's
	/// row failed. The removal stands; the entries that walk did not discard
	/// stay queued under the name, and the count of discarded messages leaves
	/// out what that walk discarded before it failed.
	pub late_walk_failed: bool,
	/// Per-token Bayesian rows dropped from the account's scope so a
	/// recreated name does not inherit the previous user's training.
	/// `0` when no database is wired or the scope was empty.
	pub bayes_tokens_removed: u64,
}

/// The full filesystem path to an account's mailbox root. Centralised so
/// the same path shape used by [`crate::imap::mailbox::mailbox_dir`] and
/// [`crate::managesieve::store::ScriptStore`] is used here too.
fn account_root(data_dir: &Path, name: &str) -> std::io::Result<PathBuf> {
	// Only the link of a moved account is followed: `remove_mailbox_dir` must
	// still see any other link at the root.
	let accounts = contained(data_dir, &data_dir.join("accounts"))?;
	account_entry(&accounts, name)
}

/// The folder named by the identifier `id`.
fn folder_of(data_dir: &Path, id: AccountId) -> std::io::Result<PathBuf> {
	let accounts = contained(data_dir, &data_dir.join("accounts"))?;
	contained_child(&contained_subdir(&accounts, BY_ID)?, &id.to_string())
}

/// What is left of an account whose name links to the folder of another
/// identifier: its own emptied folder and the link. The other folder stays.
fn drop_foreign(data_dir: &Path, name: &str, own: Option<AccountId>) -> std::io::Result<()> {
	if let Some(own) = own {
		match fs::remove_dir(folder_of(data_dir, own)?) {
			Err(error) if error.kind() != ErrorKind::NotFound => return Err(error),
			_ => {}
		}
	}
	drop_link(data_dir, name)
}

/// Remove every file inside an account's mailbox directory. Returns the
/// number of entries visited, including the directory itself; returns
/// `Ok(0)` when the directory does not exist (a freshly provisioned
/// account that has never received mail has nothing to remove).
///
/// Refuses to follow a symlink: `std::fs::remove_dir_all` does not
/// follow the top-level entry's symlink itself, but a `Meta` with
/// `file_type().is_symlink()` would let a stray symlink escape; the
/// `symlink_metadata` check rejects it before the recursive walk.
fn remove_mailbox_dir(root: &Path) -> std::io::Result<u64> {
	match fs::symlink_metadata(root) {
		Ok(meta) => {
			if meta.file_type().is_symlink() {
				return Err(std::io::Error::new(
					ErrorKind::InvalidInput,
					"refusing to follow a symlink at the account root",
				));
			}
			if !meta.is_dir() {
				return Err(std::io::Error::new(
					ErrorKind::InvalidInput,
					"account root is not a directory",
				));
			}
		}
		Err(error) if error.kind() == ErrorKind::NotFound => return Ok(0),
		Err(error) => return Err(error),
	}
	let mut visited = 0u64;
	walk_and_remove(root, &mut visited)?;
	Ok(visited + 1)
}

/// Recursive remove that counts every entry (files, subdirectories, the
/// root). We walk first to keep the count independent of whether the
/// directory is empty when we get there.
fn walk_and_remove(dir: &Path, visited: &mut u64) -> std::io::Result<()> {
	for entry in fs::read_dir(dir)?.flatten() {
		let path = entry.path();
		let meta = fs::symlink_metadata(&path)?;
		if meta.file_type().is_symlink() {
			fs::remove_file(&path)?;
			*visited += 1;
			continue;
		}
		if meta.is_dir() {
			walk_and_remove(&path, visited)?;
			fs::remove_dir(&path)?;
		} else {
			fs::remove_file(&path)?;
		}
		if !is_identifier_marker(&path) {
			*visited += 1;
		}
	}
	Ok(())
}

/// Whether `path` is the account's identifier marker, or the staging file
/// its write leaves behind: neither is a file of the mailbox, so neither is
/// counted among the files removed.
fn is_identifier_marker(path: &Path) -> bool {
	let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
		return false;
	};
	let marker = super::account_id::marker::FILE;
	name == marker
		|| name == NAME_RECORD
		|| (name.starts_with(&format!(".{marker}.")) && name.ends_with(".tmp"))
}

/// Walk the spool, decide which envelopes belong to the account, and either
/// drop them or count them as left behind. The decision on each envelope is
/// the inverse of the policy: `Discard` removes matching envelopes, `Drain`
/// leaves them. Either way, the mismatched (other-account) envelopes are
/// untouched.
///
/// An envelope belongs to the account that submitted it, which the server
/// recorded when it queued it ([`crate::storage::Envelope::account`]), and
/// not to whoever its reverse path names: a message that came in from the
/// account's address and was forwarded by another tenant is that tenant's.
/// An entry written before the account was recorded is left alone.
///
/// An entry also keeps the identifier its account held when it was queued. A
/// queue left behind by an earlier removal stays with the account that made
/// it: when both identifiers are known and differ, the entry is not
/// `account`'s.
fn process_spool_queue(
	spool: &FsSpool,
	data_dir: &Path,
	(account, account_id): (&str, Option<AccountId>),
	policy: QueuePolicy,
) -> std::io::Result<(u32, u32)> {
	let mut discarded = 0u32;
	let mut left = 0u32;
	for id in spool.list()? {
		let entry = match spool.load(id) {
			Ok(entry) => entry,
			Err(_) => continue, // A corrupt envelope is not the removal caller's problem.
		};
		let matches = entry.envelope.account.as_deref() == Some(account)
			&& same_owner(entry.envelope.account_id, account_id);
		match (matches, policy) {
			(true, QueuePolicy::Discard) => {
				// A message that kept evidence ends on record, not by vanishing
				// from the queue; an entry still owed an outcome stays.
				crate::evidence::cancel::remove(
					spool,
					&crate::evidence::service::root_of(data_dir),
					id,
				)?;
				discarded += 1;
			}
			(true, QueuePolicy::Drain) => left += 1,
			(false, _) => {}
		}
	}
	Ok((discarded, left))
}

/// Apply `policy` to the submissions `account` has held back: the number
/// taken back and the number left. Those of an earlier or later account of
/// the same name, told apart by identifier, are neither.
fn process_held(
	held: &UndoStore,
	(account, account_id): (&str, Option<AccountId>),
	policy: QueuePolicy,
) -> std::io::Result<(u32, u32)> {
	match policy {
		QueuePolicy::Discard => {
			let taken = held.take_back_account(account, account_id)?;
			Ok((taken.discarded, taken.claimed))
		}
		QueuePolicy::Drain => Ok((0, held.held_by(account, account_id)?)),
	}
}

/// Walk the queue and the undo store once more, after the account row is gone.
/// A submission the account made while the removal ran, after its first walk,
/// is taken here, as the policy says, and by then no session of the account
/// may go on. Only [`QueuePolicy::Discard`] needs the walk: a message the
/// policy keeps is counted where it is kept.
fn discard_late_submissions(
	spool: &FsSpool,
	data_dir: &Path,
	(account, account_id): (&str, Option<AccountId>),
	policy: QueuePolicy,
) -> std::io::Result<u32> {
	if policy != QueuePolicy::Discard {
		return Ok(0);
	}
	let (discarded, _) = process_spool_queue(spool, data_dir, (account, account_id), policy)?;
	let held = UndoStore::open_existing(data_dir, spool.crypto().clone())?;
	let held_discarded = match held {
		Some(held) => process_held(&held, (account, account_id), policy)?.0,
		None => 0,
	};
	Ok(discarded.saturating_add(held_discarded))
}

/// Remove `name` and its whole footprint on disk.
///
/// Order matters and is encoded here:
///
/// 1. Validate `name` with the same rule [`AccountStore`] uses for new
///    accounts, so a malformed name never reaches the filesystem.
/// 2. Resolve `name` to its full set of addresses from the store's view
///    *before* `store.remove` runs: once the row is gone the addresses
///    are no longer reachable.
/// 3. Walk the spool and act on the queue, using those addresses, and
///    take back the submissions undo send is holding for the account.
///    Doing this first means a crash after the queue walk but before the
///    directory removal leaves the queued messages either already
///    discarded (matching the policy) or still there (matching the
///    policy), and the directory row still present so a follow-up
///    retry is straightforward.
/// 4. Drop the satellites (masked addresses, app passwords, per-account
///    suppression entries).
/// 5. Remove the blobs the account owns, in the store that holds them, and
///    clear its bans. Then delete its refresh tokens, by name and by the
///    identifier its row held, and the retention rules written for it alone.
///
/// Before step 3, the stores the removal changes later (the refresh tokens and
/// their identifiers, the evidence policy, the class bindings) are read, and
/// the blob store is asked whether it can be listed: one
/// that cannot be understood stops the removal with nothing destroyed.
/// 6. Drop the per-account Bayesian rows so a recreated name does not
///    inherit the previous user's training. Tolerates a missing
///    database (`None` for `bayes`) by counting zero.
/// 7. Last, with nothing awaited in between and under the account's
///    delivery lock, recursively remove the mailbox directory at
///    `<data_dir>/accounts/<name>` and call `store.remove`, so the
///    directory row is the last thing the on-disk state loses. A crash
///    mid-flight therefore leaves an account that still exists and can
///    be re-removed, never a ghost with data on disk.
/// 8. With [`QueuePolicy::Discard`], once the row is gone, the queue is walked
///    once more, so a submission accepted after step 3 is discarded too. A
///    failure of that walk does not undo the removal; see
///    [`Removed::late_walk_failed`].
pub async fn remove_account(
	store: &AccountStore,
	spool: &FsSpool,
	data_dir: &Path,
	name: &str,
	queue: QueuePolicy,
	bayes: Option<&crate::antispam::corpus::BayesStore>,
) -> Result<Removed, StoreError> {
	remove_account_if(store, spool, data_dir, name, queue, bayes, |_| true).await
}

/// [`remove_account`] for a caller whose reach over the account has to hold
/// when the removal starts: `authorize` is asked about the account as it is
/// under the store's lock, and the account is reserved in the same write,
/// before anything of it is destroyed. A refusal answers like an account that
/// does not exist. From then until the removal ends no other write moves or
/// removes the account; if it fails half way the reservation stays, and
/// running the removal again takes it over. A second removal of the same
/// account while one runs is refused.
///
/// The submissions the account has held back by undo send are its queue too,
/// and the same policy applies to them: with [`QueuePolicy::Discard`] the
/// pending ones are taken back, so none of them is delivered after the
/// account is gone, and they are counted among the discarded; with
/// [`QueuePolicy::Drain`] they stay and are counted among those left. One the
/// releaser had already claimed is past recall, as it is for the sender's own
/// cancel, and is counted as left.
///
/// The blobs the account uploaded are deleted from the data directory. A
/// caller whose server keeps them elsewhere (`[storage.blobs]`) uses
/// [`remove_account_on`].
pub async fn remove_account_if(
	store: &AccountStore,
	spool: &FsSpool,
	data_dir: &Path,
	name: &str,
	queue: QueuePolicy,
	bayes: Option<&crate::antispam::corpus::BayesStore>,
	authorize: impl FnOnce(&DynamicAccount) -> bool + Send,
) -> Result<Removed, StoreError> {
	let blobs = crate::storage::FsBackend::new(data_dir.to_path_buf());
	remove_account_on(
		store, spool, data_dir, name, queue, bayes, &blobs, authorize,
	)
	.await
}

/// [`remove_account_if`] for a server whose blobs live in `blobs`, the store
/// the operator configured: the account's blobs are deleted there, whatever
/// it is (the data directory, or a bucket).
#[allow(clippy::too_many_arguments)]
pub async fn remove_account_on(
	store: &AccountStore,
	spool: &FsSpool,
	data_dir: &Path,
	name: &str,
	queue: QueuePolicy,
	bayes: Option<&crate::antispam::corpus::BayesStore>,
	blobs: &dyn crate::storage::BlobBackend,
	authorize: impl FnOnce(&DynamicAccount) -> bool + Send,
) -> Result<Removed, StoreError> {
	validate_name(name)?;
	if store.dynamic(name).is_none() {
		return Err(StoreError::NotFound(name.to_string()));
	}
	// The blob store is the one that cannot be read without a request, so it
	// is asked here, before anything is destroyed: a bucket that does not
	// answer must not be found out after the rest of the account is gone.
	blobs.check_usable().await.map_err(|error| {
		StoreError::Io(std::io::Error::other(format!(
			"the blob store cannot be listed; the account was not removed: {error}"
		)))
	})?;
	let running = Arc::new(store.running_removal(name)?);
	// Refuses an unsettled name before anything of it is destroyed.
	link_of_another(data_dir, name, None).map_err(StoreError::Io)?;
	let reserved = store.reserve_removal(name, data_dir, authorize)?;
	let addresses = reserved.addresses;
	// Read while the row is there: it finds the records of the factor once the
	// row is gone.
	let factor_secret = store.dynamic(name).and_then(|account| account.totp_secret);

	let (mut queued_messages_discarded, mut queued_messages_left) =
		process_spool_queue(spool, data_dir, (name, reserved.id), queue).map_err(StoreError::Io)?;
	// The submissions the account holds back by undo send are its queue too.
	// They are sealed with the server's keys, so they are read with the
	// spool's: a store that is there and cannot be opened stops the removal
	// rather than leaving them behind.
	let held =
		UndoStore::open_existing(data_dir, spool.crypto().clone()).map_err(StoreError::Io)?;
	if let Some(held) = held {
		let (discarded, left) =
			process_held(&held, (name, reserved.id), queue).map_err(StoreError::Io)?;
		queued_messages_discarded = queued_messages_discarded.saturating_add(discarded);
		queued_messages_left = queued_messages_left.saturating_add(left);
	}

	let masked_addresses = store.remove_all_masked(name)?;

	let app_passwords = store.remove_all_app_passwords(name)?;

	// A recreated account with the same name must not inherit the class
	// the previous owner's mail was granted.
	crate::evidence::bindings::update(data_dir, |bindings| {
		bindings.accounts.remove(&name.to_ascii_lowercase());
	})
	.map_err(StoreError::Io)?;

	let suppression = SuppressionList::open(data_dir).map_err(StoreError::Io)?;
	let mut suppressed_addresses = suppression.remove_all_for(name).map_err(StoreError::Io)?;
	// The bounce counts and lists are keyed by the sending address as well as
	// by the account name, and a recreated account must start with none.
	for address in &addresses {
		suppressed_addresses = suppressed_addresses.saturating_add(
			suppression
				.remove_all_for(address)
				.map_err(StoreError::Io)?,
		);
	}

	let correspondents = CorrespondentStore::open(data_dir).map_err(StoreError::Io)?;
	let correspondent_addresses = correspondents
		.remove_all_for(name)
		.map_err(StoreError::Io)?;

	// The blobs the account owns, in the store that holds them: its
	// partition and the blobs of the shared pool older versions wrote that it
	// is recorded as owning. A store that cannot be listed or deleted from
	// stops the removal. The partition carries the identifier the account
	// held, so that a partition that belongs to another account is left as
	// it is.
	if let Some(partition) = crate::storage::BlobAccount::new_with_id(name, reserved.id) {
		blobs
			.purge_account_guarded(&partition, Arc::clone(&running))
			.await
			.map_err(|error| match error {
				crate::storage::BlobError::Io(error) => StoreError::Io(error),
				other => StoreError::Io(std::io::Error::other(other.to_string())),
			})?;
		may_block(|| crate::storage::blob_usage::forget(data_dir, &partition));
	}

	// Clear every ban row keyed on this account name so a recreated
	// account does not inherit a ban from its predecessor.
	if let Some(ban_store) = store.ban_store() {
		ban_store.remove_account(name).await;
	}

	// Drop the per-account Bayesian rows last (after every on-disk
	// footprint is gone). A missing database means the operator runs
	// without a corpus; the count stays at zero and the recreated
	// account simply has no training history.
	//
	// A failure here aborts the whole removal rather than leaving the
	// row in place: the mailbox, satellites and queue are already gone,
	// so the only thing the aborted call leaves behind is the on-disk
	// dynamic-account row, and the operator can retry. A recreated
	// account name reusing a stale corpus is the silent leak this
	// prevents, and `remove_account`'s own row in `accounts.toml` is
	// the lever that lets the retry pick up where the first call
	// stopped.
	let bayes_tokens_removed = match bayes {
		Some(store) => match store.forget_scope(name).await {
			Ok(removed) => removed,
			Err(error) => {
				return Err(StoreError::BayesPurge {
					account: name.to_string(),
					source: error,
				});
			}
		},
		None => 0,
	};

	// Keys bound to this name go with the account.
	crate::api::api_keys::ApiKeyStore::open(data_dir)
		.and_then(|mut keys| keys.revoke_bound_to(name))
		.map_err(StoreError::Io)?;

	// The refresh tokens granted to the account, by name and by identifier,
	// so a token that is still alive does not sign in whoever takes the name.
	// An access token already issued carries the identifier, and the API
	// refuses it once the name belongs to another account.
	crate::api::oauth::forget_account(data_dir, name, reserved.id).map_err(StoreError::Io)?;

	// The retention rules written for this account alone. The rules of
	// another account of the same name are not this account's rules and stay.
	crate::evidence::policy::forget_account(
		&crate::evidence::service::root_of(data_dir),
		name,
		reserved.id,
	)
	.map_err(StoreError::Io)?;

	// The mailbox and the directory row go together, under the account's
	// admission lock and with nothing awaited between them. A delivery
	// takes the same lock around its write and re-reads the directory under
	// it, so one that already passed the recipient check either finishes
	// before this block (and its mail is removed here) or finds the account
	// gone and stores nothing. Without the lock it could write after the
	// walk.
	let mailbox_files = may_block(|| -> Result<_, StoreError> {
		let lock = crate::smtp::quota::delivery_lock_for(data_dir, name);
		let _admission = lock.lock().unwrap_or_else(|e| e.into_inner());
		// A link to the folder of another identifier is dropped alone, and what
		// goes is the folder of the identifier this account has.
		let foreign = link_of_another(data_dir, name, reserved.id).map_err(StoreError::Io)?;
		let mailbox_root = match (foreign, reserved.id) {
			(false, _) => Some(account_root(data_dir, name)),
			(true, own) => own.map(|own| folder_of(data_dir, own)),
		}
		.transpose()
		.map_err(StoreError::Io)?;
		// An index batch of the account is over, and none starts, while the
		// folder goes.
		let _index = mailbox_root.as_deref().map(crate::search::retire);
		let mut files = match &mailbox_root {
			Some(root) => remove_mailbox_dir(root).map_err(StoreError::Io)?,
			None => 0,
		};
		for aside in detached_of(data_dir, name, reserved.id).map_err(StoreError::Io)? {
			files += remove_mailbox_dir(&aside).map_err(StoreError::Io)?;
			fs::remove_dir(&aside).map_err(StoreError::Io)?;
		}
		match foreign {
			true => drop_foreign(data_dir, name, reserved.id),
			false => unlink_account(data_dir, name),
		}
		.map_err(StoreError::Io)?;
		store.remove_reserved(name, &reserved.token)?;
		Ok(files)
	})?;
	// The recovery codes and the last accepted step go only now: a removal that
	// stops earlier leaves an account that still needs them. A failure here
	// leaves records no account reads, and the removal stands.
	if let Err(error) =
		may_block(|| store.forget_second_factor(name, reserved.id, factor_secret.as_deref()))
	{
		tracing::warn!(%error, "the second-factor records of a removed account could not be removed");
	}
	// The row is gone, so the removal stands whatever this walk meets: a
	// failure is logged and reported, and the entries it did not reach stay
	// queued under the name.
	// The walk reads and decrypts every queued envelope, so it runs where
	// the runtime worker is handed over, as the block above does.
	let late_walk_failed =
		match may_block(|| discard_late_submissions(spool, data_dir, (name, reserved.id), queue)) {
			Ok(late) => {
				queued_messages_discarded = queued_messages_discarded.saturating_add(late);
				false
			}
			Err(error) => {
				tracing::warn!(
					%error,
					"the queue walk after a removal failed; the submissions it did not reach stay queued"
				);
				true
			}
		};

	Ok(Removed {
		mailbox_files,
		masked_addresses,
		app_passwords,
		suppressed_addresses,
		correspondent_addresses,
		queued_messages_discarded,
		queued_messages_left,
		late_walk_failed,
		bayes_tokens_removed,
	})
}

/// Read the stores the removal changes at its end, so that one that cannot be
/// read is found before anything is deleted.
fn check_stores(data_dir: &Path) -> Result<(), StoreError> {
	crate::api::oauth::check_stores(data_dir).map_err(StoreError::Io)?;
	crate::evidence::policy::load(&crate::evidence::service::root_of(data_dir))
		.map_err(StoreError::Io)?;
	crate::evidence::bindings::load(data_dir).map_err(StoreError::Io)?;
	super::FactorLedger::new(data_dir)
		.check()
		.map_err(StoreError::Io)?;
	Ok(())
}

pub(super) mod reservation;

#[cfg(test)]
mod tests;
