//! Tiny I/O helpers for `src/storage/delivery/mod.rs`: persist the IMAP
//! `.flags` sidecar a Sieve `addflag`/`setflag` produces, the mailbox-name
//! safety check, the stored spelling of a Sieve `fileinto` target, and the
//! answer to a message none of whose copies could be kept.
//! Pulled out so the parent stays focused on the delivery decision tree.

use std::collections::BTreeMap;
use uuid::Uuid;

use crate::smtp::sink::SinkError;

use super::Delivered;
use crate::storage::spool::{sync_dir, write_sync};
use crate::util::path_component::AccountName;

/// Persist Sieve-assigned flags as the message's IMAP `.flags` sidecar, so
/// a `setflag`/`addflag` filter is reflected when the mailbox is opened.
/// Returns the sidecar's path when one was written.
pub(super) fn write_flag_sidecar(
	new_dir: &std::path::Path,
	id: Uuid,
	flag_tokens: &[String],
) -> Option<std::path::PathBuf> {
	use crate::util::path_component::{MessageExt, message_file};
	let flags: Vec<crate::imap::mailbox::Flag> = flag_tokens
		.iter()
		.take(crate::sieve::interp::MAX_FLAGS)
		.filter_map(|token| crate::imap::mailbox::Flag::parse(token))
		.collect();
	if flags.is_empty() {
		return None;
	}
	let bytes = serde_json::to_vec(&flags).ok()?;
	let path = message_file(new_dir, id, MessageExt::Flags).ok()?;
	write_sync(&path, &bytes).ok()?;
	Some(path)
}

/// Sync `leaf` and every directory above it up to `data_dir`, so a message
/// renamed into `leaf`, and whatever directory was made on the way to it,
/// survives a power cut.
///
/// The whole chain is synced on every delivery, not only what this one
/// created: a directory made by another writer, or by an earlier attempt
/// that failed before its sync, may not be durable yet.
pub(crate) fn sync_up_to(
	leaf: &std::path::Path,
	data_dir: &std::path::Path,
) -> std::io::Result<()> {
	// Both are resolved: a data directory reached through a link would
	// otherwise share no prefix with the leaf, and nothing would be synced.
	let root = std::fs::canonicalize(data_dir)?;
	let leaf = std::fs::canonicalize(leaf)?;
	leaf.ancestors()
		.take_while(|dir| dir.starts_with(&root))
		.try_for_each(sync_dir)
}

/// The most folders an account may hold before a Sieve `fileinto` stops
/// creating new ones (INBOX counts). A script that files by something a
/// sender chooses, such as `fileinto "${1}"` on the Subject, would otherwise
/// make one for every message; past this the message is kept in INBOX.
pub(super) const MAX_AUTO_FOLDERS: usize = 200;

/// A mailbox name a routing rule may target: levels of ASCII letters,
/// digits, `-`, `_` and space, separated by the `/` hierarchy delimiter, at
/// most 64 bytes in all. Each level is a valid folder level, so the name maps
/// to one directory under `folders/` like any other mailbox.
pub(super) fn is_safe_mailbox(name: &str) -> bool {
	name.len() <= 64
		&& name.split('/').all(|level| {
			!level.is_empty()
				&& level
					.chars()
					.all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ' '))
		})
}

/// The stored spelling of a mailbox a Sieve script names. Sieve names are
/// UTF-8 (RFC 5228) and folders are stored under their modified
/// UTF-7 encoding, so `fileinto "Año"` reaches the folder an IMAP `CREATE`
/// of the same name made (`A&APE-o`), and `fileinto "Lists/Rust"` reaches
/// the subfolder `Rust` of `Lists`. `None` when IMAP would refuse the name
/// too, such as one with an empty level (`Lists//Rust`).
pub(super) fn sieve_mailbox(name: &str) -> Option<String> {
	use crate::util::path_component::MailboxName;
	// The name is what a script built, perhaps from a header a sender wrote:
	// not longer than a person would name a folder, and nothing that changes
	// the direction text is shown in.
	if name.chars().count() > MAX_FOLDER_NAME_CHARS
		|| name
			.chars()
			.any(crate::util::validation::is_bidi_or_invisible)
	{
		return None;
	}
	let stored = crate::util::mutf7::encode(name);
	match MailboxName::new(&stored).ok()? {
		MailboxName::Inbox => Some("INBOX".to_string()),
		MailboxName::Folder(_) => Some(stored),
	}
}

/// The longest folder name, in characters, a Sieve `fileinto` may use.
const MAX_FOLDER_NAME_CHARS: usize = 128;

/// The most levels a folder made by a Sieve `fileinto` may have.
const MAX_AUTO_DEPTH: usize = 4;

/// Make the folder `mailbox` for a Sieve `fileinto`, and its missing
/// superiors, if the account stays within [`MAX_AUTO_FOLDERS`] folders after
/// it. The folders it would make are counted, every level of a deep name, and
/// the check and the creation happen under one lock per account, so two
/// deliveries at once cannot each find room for the same last folder.
///
/// `false` when nothing was made and the folder does not exist: too deep, no
/// room, or the lock could not be taken. The caller keeps the message.
pub(super) fn create_mailbox_within_limit(
	data_dir: &std::path::Path,
	account: &str,
	mailbox: &str,
) -> bool {
	use crate::util::mailbox_path::DELIMITER;
	if mailbox_exists(data_dir, account, mailbox) {
		return true;
	}
	let levels: Vec<&str> = mailbox.split(DELIMITER).collect();
	if levels.len() > MAX_AUTO_DEPTH {
		return false;
	}
	let Some(lock_path) = AccountName::new(account)
		.ok()
		.and_then(|name| name.root(data_dir).ok())
		.and_then(|root| root.file(".folders.lock").ok())
	else {
		return false;
	};
	if crate::storage::lock::create_private(&lock_path).is_err() {
		return false;
	}
	let Ok(_lock) =
		crate::util::blocking::may_block(|| crate::storage::lock::FileLock::acquire(&lock_path))
	else {
		return false;
	};
	// Under the lock: whatever a delivery just before made is counted.
	if mailbox_exists(data_dir, account, mailbox) {
		return true;
	}
	let missing = (1..=levels.len())
		.filter(|upto| !mailbox_exists(data_dir, account, &levels[..*upto].join("/")))
		.count();
	if crate::imap::mailbox::list(data_dir, account).len() + missing > MAX_AUTO_FOLDERS {
		return false;
	}
	ensure_mailbox(data_dir, account, mailbox);
	mailbox_exists(data_dir, account, mailbox)
}

/// Whether the named mailbox already exists in the account (INBOX is
/// always present for a valid account).
pub(super) fn mailbox_exists(data_dir: &std::path::Path, account: &str, mailbox: &str) -> bool {
	if mailbox.eq_ignore_ascii_case("INBOX") {
		return AccountName::new(account).is_ok();
	}
	crate::imap::mailbox::exists(data_dir, account, mailbox)
}

/// Create the named mailbox if it does not exist (RFC 5490 §3.2 `:create`).
/// Errors from `imap::mailbox::create` are swallowed: a failed create
/// turns the fileinto into a run-time error that the delivery path
/// falls back from, never a delivery failure that loses mail.
pub(super) fn ensure_mailbox(data_dir: &std::path::Path, account: &str, mailbox: &str) {
	let _ = crate::imap::mailbox::create(data_dir, account, mailbox);
}

/// The flags of the copy filed into `folder` (`None` is the inbox): the
/// `:flags` its `fileinto` gave (RFC 5232 section 5), else the run's own.
pub(super) fn copy_flags<'a>(
	names: &[String],
	by_name: &'a BTreeMap<String, Vec<String>>,
	run: &'a [String],
	folder: Option<&str>,
) -> &'a [String] {
	names
		.iter()
		.find(|name| sieve_mailbox(name).as_deref() == folder)
		.and_then(|name| by_name.get(name))
		.map_or(run, Vec::as_slice)
}

/// The temporary failure for a message with a copy that was neither stored
/// nor reported: one warning for each account it did not reach, with no
/// message content. The sender tries again.
pub(super) fn not_kept(accounts: &[&str]) -> SinkError {
	for account in accounts {
		tracing::warn!(
			account = %crate::log_id::account(account),
			"a copy was neither stored nor reported; the message is answered with a temporary failure so the sender tries again"
		);
	}
	SinkError::Unavailable("a message could not be kept: a mailbox is full".into())
}

/// The failure of a message none of whose copies was stored. A copy that was
/// neither stored nor reported is a temporary failure, so the sender tries again:
/// a full-mailbox answer would have it bounce a message no rule's report may
/// follow.
pub(super) fn refused_all(delivered: &Delivered, unanswered: &[&str]) -> SinkError {
	if unanswered.is_empty() {
		return SinkError::MailboxFull(delivered.over_quota[0].clone());
	}
	not_kept(unanswered)
}
