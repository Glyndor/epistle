//! Filesystem-backed mailboxes: INBOX at `accounts/<name>/new/`, other
//! mailboxes under `accounts/<name>/folders/<mailbox>/new/`.
//!
//! The mailbox snapshot, the per-mailbox CRUD and the message-counter
//! helpers live in this file. The [`Flag`] type, its serde shape and
//! the helpers that operate on flag sets live in a sibling module;
//! callers reach the type through the `crate::imap::mailbox` path
//! the rest of the crate already uses.

mod defaults;
mod flag;
mod hierarchy;
pub(crate) mod journal;

pub(crate) use defaults::{ensure_defaults, ensure_defaults_with};

pub use flag::{
	Flag, count_keywords, dedup_flags, flag_key, flag_set_contains, keywords_in, render_flags,
};

use std::path::{Path, PathBuf};

use uuid::Uuid;

use crate::imap::changelog::{Change, Op};
use crate::imap::internal_date::InternalDate;
use crate::storage::MessageCrypto;
use crate::util::mailbox_path;
use crate::util::path_component::{
	AccountName, AccountRoot, FixedDir, MailboxName, MessageExt, folders_dir, message_file,
};
use crate::util::path_containment::contained_child;

/// A snapshot of one mailbox at SELECT time. Sequence numbers are positions
/// in `messages` (1-based); UIDs are persistent, assigned in arrival order.
#[derive(Debug)]
pub struct Snapshot {
	pub(super) account_dir: PathBuf,
	/// The account root (`<data_dir>/accounts/<name>`); used as the parent of
	/// the per-account `.archive/` directory when retention is enabled.
	pub(super) account_root: AccountRoot,
	/// The mailbox this snapshot was opened for, used to stamp the archive
	/// sidecar so a restored message knows where it came from.
	pub(super) mailbox: String,
	pub(super) messages: Vec<MessageRef>,
	pub(super) uid_validity: u32,
	/// The mailbox's object id (RFC 8474), fixed for as long as the mailbox
	/// exists and recorded in `.mailbox-id`. Boxed so that a selected mailbox
	/// keeps the size of a connection state under what the linter allows.
	pub(super) mailbox_id: Box<Uuid>,
	/// Next UID to assign (one past the highest assigned), persisted.
	pub(super) uid_next: u32,
	/// Highest mod-sequence in the mailbox (CONDSTORE, RFC 7162).
	pub(super) highest_modseq: u64,
	/// At-rest crypto for decoding message bodies on read.
	pub(super) crypto: MessageCrypto,
	/// Days to keep expunged messages in `<account_root>/.archive/` before
	/// the hourly sweeper removes them. `0` keeps the legacy behaviour:
	/// expunge deletes the on-disk files immediately.
	pub(super) retention_days: u64,
	/// Unix time used as the deletion timestamp when an expunge archives a
	/// message. Sampled once at open in production; injected by [`open_at`]
	/// so tests are deterministic.
	pub(super) now: u64,
	/// Whether this snapshot came from the metadata index (fast path). Used by
	/// tests to prove the index path is exercised and skips the sidecar reads.
	#[cfg(test)]
	pub loaded_from_index: bool,
}

/// One message in the snapshot.
#[derive(Debug, Clone)]
pub struct MessageRef {
	/// Persistent UID assigned at delivery; position in the mailbox's UID
	/// space (independent of sequence numbers).
	pub uid: u32,
	pub(super) id: Uuid,
	/// RFC 5322 size of the message in octets.
	pub size: u64,
	/// Permanent flags currently set on the message.
	pub flags: Vec<Flag>,
	/// File mtime; used for INTERNALDATE.
	pub internal_date: std::time::SystemTime,
	/// Minutes east of UTC that INTERNALDATE is shown in: the zone of the
	/// APPEND date-time, UTC otherwise.
	pub internal_zone: i16,
	/// Mod-sequence of the last flag change (CONDSTORE, RFC 7162).
	pub modseq: u64,
}

impl MessageRef {
	/// The message's stable UUID (its on-disk `<id>.eml` name).
	pub fn id(&self) -> Uuid {
		self.id
	}

	/// Build a [`MessageRef`] from index-decoded fields. Used by the metadata
	/// index loader, which holds the same per-message data the FS scan gathers.
	pub(super) fn from_index(
		uid: u32,
		id: Uuid,
		size: u64,
		flags: Vec<Flag>,
		internal_date: std::time::SystemTime,
		modseq: u64,
	) -> MessageRef {
		MessageRef {
			uid,
			id,
			size,
			flags,
			internal_date,
			internal_zone: 0,
			modseq,
		}
	}
}

/// Whether a client-supplied mailbox name is a valid folder name. `INBOX` is
/// not a folder and is refused here.
pub fn valid_name(name: &str) -> bool {
	MailboxName::folder(name).is_ok()
}

/// The on-disk directory of a mailbox (its `new/` subdirectory). `None` when
/// the account or the mailbox name is not a plain path component.
pub fn mailbox_dir(data_dir: &Path, account: &str, mailbox: &str) -> Option<PathBuf> {
	let account = AccountName::new(account).ok()?;
	let mailbox = MailboxName::new(mailbox).ok()?;
	mailbox.messages_dir(&account, data_dir).ok()
}

/// Whether a mailbox exists. INBOX always exists for a valid account.
pub fn exists(data_dir: &Path, account: &str, mailbox: &str) -> bool {
	if mailbox.eq_ignore_ascii_case("INBOX") {
		return AccountName::new(account).is_ok();
	}
	mailbox_dir(data_dir, account, mailbox).is_some_and(|dir| dir.is_dir())
}

/// Create a mailbox, and every missing superior of it (RFC 9051 §6.3.4).
/// A trailing `/` only says the client means to create children under the
/// name, so it is dropped. Fails if the name is invalid or already exists.
pub fn create(data_dir: &Path, account: &str, mailbox: &str) -> std::io::Result<()> {
	let account = AccountName::new(account)?;
	let mailbox = mailbox_path::canonical(mailbox.strip_suffix('/').unwrap_or(mailbox));
	let dir = MailboxName::folder(&mailbox)
		.map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid mailbox name"))?
		.messages_dir(&account, data_dir)?;
	if dir.is_dir() {
		return Err(std::io::Error::new(
			std::io::ErrorKind::AlreadyExists,
			"mailbox already exists",
		));
	}
	let mut changes = hierarchy::create_superiors(data_dir, &account, &mailbox)?;
	hierarchy::make_mailbox(data_dir, &account, &dir)?;
	changes.push(Change::mailbox(Op::Created, &mailbox));
	journal::note(data_dir, &account, &changes);
	Ok(())
}

/// Delete a mailbox and its messages. INBOX cannot be deleted, and neither
/// can a mailbox with children: the answer carries `[HASCHILDREN]` (RFC 9051
/// §6.3.5, §7.1).
pub fn delete(data_dir: &Path, account: &str, mailbox: &str) -> std::io::Result<()> {
	let mailbox = mailbox_path::canonical(mailbox);
	let account_name = AccountName::new(account)?;
	let dir = MailboxName::folder(&mailbox)
		.ok()
		.and_then(|folder| folder.folder_dir(&account_name, data_dir).ok().flatten())
		.ok_or_else(|| {
			std::io::Error::new(
				std::io::ErrorKind::InvalidInput,
				"cannot delete this mailbox",
			)
		})?;
	if !dir.is_dir() {
		return Err(std::io::Error::new(
			std::io::ErrorKind::NotFound,
			"no such mailbox",
		));
	}
	if hierarchy::has_children(data_dir, account, &mailbox) {
		return Err(std::io::Error::new(
			std::io::ErrorKind::InvalidInput,
			"[HASCHILDREN] delete the mailboxes under it first",
		));
	}
	// The messages go with the mailbox: each one is destroyed for JMAP.
	let ids = journal::message_ids(data_dir, &contained_child(&dir, "new")?);
	std::fs::remove_dir_all(dir)?;
	let mut changes: Vec<Change> = ids
		.into_iter()
		.map(|id| Change::email(Op::Destroyed, id))
		.collect();
	changes.push(Change::mailbox(Op::Destroyed, &mailbox));
	journal::note(data_dir, &account_name, &changes);
	super::special_use::roles::forget(data_dir, account_name.as_str(), &mailbox);
	Ok(())
}

/// Rename a mailbox with every mailbox below it (RFC 9051 §6.3.6). INBOX
/// cannot be renamed, and a mailbox cannot move into its own subtree.
pub fn rename(data_dir: &Path, account: &str, from: &str, to: &str) -> std::io::Result<()> {
	let account = AccountName::new(account)?;
	let from = mailbox_path::canonical(from);
	let to = mailbox_path::canonical(to);
	hierarchy::rename_subtree(data_dir, &account, &from, &to)?;
	super::special_use::roles::moved(data_dir, account.as_str(), &from, &to);
	Ok(())
}

/// Existing mailbox names: INBOX plus folders, sorted. Folder directories are
/// read back through [`mailbox_path::stored_name`], so a directory that is
/// not exactly the on-disk spelling of a valid name is not a mailbox. An
/// account that is not a plain directory name has only INBOX.
pub fn list(data_dir: &Path, account: &str) -> Vec<String> {
	let mut names = vec!["INBOX".to_string()];
	let Ok(account) = AccountName::new(account) else {
		return names;
	};
	let entries = folders_dir(&account, data_dir)
		.and_then(|folders| crate::util::fs_walk::rooted::read_dir(data_dir, folders));
	if let Ok(entries) = entries {
		for entry in entries.flatten() {
			if entry.file_type().is_ok_and(|kind| kind.is_dir())
				&& let Some(name) = entry.file_name().to_str()
				&& let Some(stored) = mailbox_path::stored_name(name)
			{
				names.push(stored);
			}
		}
	}
	names[1..].sort();
	names
}

/// Append a message to a mailbox crash-safely, with flags, encoding the body
/// through `crypto` at rest. Standalone because APPEND may target a mailbox that
/// is not selected.
pub fn append(
	data_dir: &Path,
	account: &str,
	mailbox: &str,
	flags: &[Flag],
	data: &[u8],
	crypto: &MessageCrypto,
) -> std::io::Result<Uuid> {
	append_dated(data_dir, account, mailbox, flags, None, data, crypto)
}

/// [`append`] with the INTERNALDATE an IMAP APPEND names or a COPY carries
/// over. The instant is kept as the message file's modification time, which
/// is where the scan reads INTERNALDATE from, and a zone other than UTC in a
/// sidecar written before the message appears; `None` leaves it at the
/// arrival time.
pub fn append_dated(
	data_dir: &Path,
	account: &str,
	mailbox: &str,
	flags: &[Flag],
	date: Option<InternalDate>,
	data: &[u8],
	crypto: &MessageCrypto,
) -> std::io::Result<Uuid> {
	let account = AccountName::new(account)?;
	let mailbox = &*mailbox_path::canonical(mailbox);
	let account_dir = MailboxName::new(mailbox)
		.map_err(|_| std::io::Error::other("invalid mailbox name"))?
		.messages_dir(&account, data_dir)?;
	let tmp_dir = account.root(data_dir)?.child(FixedDir::Tmp)?;
	let new_mailbox = !mailbox.eq_ignore_ascii_case("INBOX") && !account_dir.is_dir();
	let mut changes = Vec::with_capacity(3);
	if new_mailbox {
		changes = hierarchy::create_superiors(data_dir, &account, mailbox)?;
	}
	std::fs::create_dir_all(&account_dir)?;
	std::fs::create_dir_all(&tmp_dir)?;

	let id = Uuid::now_v7();
	let tmp = message_file(&tmp_dir, id, MessageExt::Eml)?;
	std::fs::write(&tmp, &crypto.encode_for_account(account.as_str(), data)?)?;
	if let Some(date) = date {
		std::fs::File::options()
			.write(true)
			.open(&tmp)?
			.set_modified(date.time)?;
		super::internal_date::write_zone(&account_dir, id, date.zone)?;
	}
	// The flags file goes in first: the rename below is what makes the
	// message visible, and a reader that sees it finds its flags in place.
	if !flags.is_empty() {
		super::flags::write_flags(&account_dir, id, flags)?;
	}
	if let Err(error) = std::fs::rename(&tmp, message_file(&account_dir, id, MessageExt::Eml)?) {
		if !flags.is_empty() {
			let _ = std::fs::remove_file(message_file(&account_dir, id, MessageExt::Flags)?);
		}
		return Err(error);
	}
	if new_mailbox {
		changes.push(Change::mailbox(Op::Created, mailbox));
	}
	changes.push(Change::email(Op::Created, id));
	changes.push(Change::mailbox(Op::Updated, mailbox));
	journal::note(data_dir, &account, &changes);
	Ok(id)
}

/// The `(UIDVALIDITY, UID)` assigned to an appended message, for the UIDPLUS
/// `APPENDUID` response. `None` if the mailbox can no longer be opened or the
/// message has already vanished.
pub fn appenduid(data_dir: &Path, account: &str, mailbox: &str, id: Uuid) -> Option<(u32, u32)> {
	// Only UIDs are read here, never a message body, so no key is needed.
	let snapshot = Snapshot::open(data_dir, account, mailbox, &MessageCrypto::disabled()).ok()?;
	let uid = snapshot.messages().find(|message| message.id == id)?.uid;
	Some((snapshot.uid_validity(), uid))
}

/// Take back messages [`append`] stored in `mailbox`, by id: a multi-message
/// write that stops half way calls this so the mailbox keeps none of the
/// copies it had written. Ids that are no longer there are ignored.
pub fn remove_appended(data_dir: &Path, account: &str, mailbox: &str, ids: &[Uuid]) {
	if ids.is_empty() {
		return;
	}
	let Ok(mut snapshot) = Snapshot::open(data_dir, account, mailbox, &MessageCrypto::disabled())
	else {
		return;
	};
	let uids: Vec<u32> = snapshot
		.messages()
		.filter(|message| ids.contains(&message.id))
		.map(|message| message.uid)
		.collect();
	if let Err(error) = snapshot.remove_uids(&uids) {
		tracing::warn!(%error, "cannot take back the copies of a failed multi-message write");
	}
}

/// The `(UIDVALIDITY, UID)` for the message in `mailbox` whose
/// `Message-ID:` matches `message_id`. Used by the save-sent dedup
/// path so a client APPEND that targets a Message-ID the server
/// already stored can answer `OK [APPENDUID ...]` without writing a
/// second copy.
pub fn appenduid_for_message_id(
	data_dir: &Path,
	account: &str,
	mailbox: &str,
	message_id: &str,
) -> Option<(u32, u32)> {
	let snapshot = Snapshot::open(data_dir, account, mailbox, &MessageCrypto::disabled()).ok()?;
	let uid = lookup_message_id_in_mailbox(data_dir, account, mailbox, message_id)
		.ok()
		.flatten()?;
	// The UIDPLUS code requires UIDVALIDITY + UID; we already know
	// the UID from the lookup, the validity comes from the snapshot.
	let _ = snapshot.messages().find(|m| m.uid == uid)?;
	Some((snapshot.uid_validity(), uid))
}

/// Total bytes stored for an account: the sum of every message's plaintext size
/// across INBOX, every folder, and the per-account archive (RFC 9208 STORAGE
/// usage). Counts the message size a client sees, so quota is unaffected by
/// whether the store is encrypted. Archived messages count toward the quota:
/// they are still messages stored on behalf of the account.
pub fn account_usage(data_dir: &Path, account: &str, crypto: &MessageCrypto) -> u64 {
	let Ok(account_name) = AccountName::new(account) else {
		return 0;
	};
	let _warnings = crate::util::fs_walk::warning_scope();
	let mut total = 0u64;
	for mailbox in list(data_dir, account) {
		let Some(dir) = mailbox_dir(data_dir, account, &mailbox) else {
			continue;
		};
		let Ok(entries) = crate::util::fs_walk::rooted::read_dir(data_dir, &dir) else {
			continue;
		};
		for entry in entries.flatten() {
			if entry.file_type().is_ok_and(|kind| kind.is_file())
				&& entry
					.file_name()
					.to_str()
					.is_some_and(|name| name.ends_with(".eml"))
				&& let Ok(meta) = entry.metadata()
			{
				total += crypto.stored_plaintext_len(data_dir, &entry.path(), meta.len());
			}
		}
	}
	let archive = account_name
		.root(data_dir)
		.and_then(|root| root.child(FixedDir::Archive));
	if let Ok(entries) =
		archive.and_then(|archive| crate::util::fs_walk::rooted::read_dir(data_dir, archive))
	{
		for entry in entries.flatten() {
			if entry.file_type().is_ok_and(|kind| kind.is_file())
				&& entry
					.file_name()
					.to_str()
					.is_some_and(|name| name.ends_with(".eml"))
				&& let Ok(meta) = entry.metadata()
			{
				total += crypto.stored_plaintext_len(data_dir, &entry.path(), meta.len());
			}
		}
	}
	total
}

/// Look up the UID of the message in `mailbox` whose `Message-ID:` header
/// equals `message_id`. Returns `None` when the mailbox does not exist
/// or no message matches; an empty `message_id` returns `None` without
/// a scan. The bytes of the header are read lazily and compared byte for
/// byte, so a CRLF-vs-LF mismatch between the writer and a follower would
/// be detected and the caller would see `None`; the saver treats the
/// absent UID as "unknown", which still de-duplicates through the
/// Message-ID guard.
pub fn lookup_message_id_in_mailbox(
	data_dir: &Path,
	account: &str,
	mailbox: &str,
	message_id: &str,
) -> std::io::Result<Option<u32>> {
	if message_id.is_empty() {
		return Ok(None);
	}
	let account_name = match AccountName::new(account) {
		Ok(name) => name,
		Err(_) => return Ok(None),
	};
	let mailbox_name = match MailboxName::new(mailbox) {
		Ok(name) => name,
		Err(_) => return Ok(None),
	};
	let dir = match mailbox_name.messages_dir(&account_name, data_dir) {
		Ok(dir) => dir,
		Err(_) => return Ok(None),
	};
	if !dir.is_dir() {
		return Ok(None);
	}
	let snapshot = match Snapshot::open(data_dir, account, mailbox, &MessageCrypto::disabled()) {
		Ok(snapshot) => snapshot,
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
		Err(error) => return Err(error),
	};
	let target = message_id.as_bytes().to_vec();
	for message in snapshot.messages() {
		let path = std::path::Path::new(&dir).join(format!("{}.eml", message.id));
		let bytes = match std::fs::read(&path) {
			Ok(bytes) => bytes,
			Err(_) => continue,
		};
		if message_id_in(&bytes, &target) {
			return Ok(Some(message.uid));
		}
	}
	Ok(None)
}

/// Look up the UID of the message already in `Sent` for `account` with
/// the given `Message-ID:`. Shortcut for the saver's "is the client
/// append first?" reverse direction.
pub fn lookup_message_id_in_sent(
	data_dir: &Path,
	account: &str,
	message_id: &str,
) -> std::io::Result<Option<u32>> {
	let sent = super::special_use::sent_folder(data_dir, account);
	lookup_message_id_in_mailbox(data_dir, account, &sent, message_id)
}

/// Whether `data` carries `Message-ID: <message_id>` in its header
/// block. The match is on the unfolded header line; folded continuations
/// do not start a new field. Comparison is case-insensitive on the field
/// name and exact on the value (the value carries the unique id the
/// sender picked).
fn message_id_in(data: &[u8], message_id: &[u8]) -> bool {
	let header_end = header_block_end(data);
	let block = &data[..header_end];
	let needle = b"message-id";
	for line in block.split(|&b| b == b'\n') {
		let line = if line.last() == Some(&b'\r') {
			&line[..line.len() - 1]
		} else {
			line
		};
		if line.is_empty() {
			return false;
		}
		if matches!(line.first(), Some(b' ' | b'\t')) {
			continue;
		}
		let Some(colon) = line.iter().position(|&b| b == b':') else {
			continue;
		};
		if !line[..colon].eq_ignore_ascii_case(needle) {
			continue;
		}
		let value = line[colon + 1..].trim_ascii();
		return value == message_id;
	}
	false
}

/// Byte index of the blank line that ends the header block. Mirrors
/// the helper in `crate::smtp::trace`, kept local so the mailbox
/// module stays self-contained.
fn header_block_end(data: &[u8]) -> usize {
	let mut i = 0;
	while i < data.len() {
		if data[i] == b'\n' {
			match data.get(i + 1) {
				Some(b'\n') | Some(b'\r') => return i + 1,
				_ => {}
			}
		}
		i += 1;
	}
	data.len()
}

/// Subscribe to a mailbox (the mailbox must already exist).
pub fn subscribe(data_dir: &Path, account: &str, mailbox: &str) -> std::io::Result<()> {
	super::subscriptions::subscribe(data_dir, account, mailbox)
}
/// Remove a subscription. Silently succeeds if not subscribed.
pub fn unsubscribe(data_dir: &Path, account: &str, mailbox: &str) -> std::io::Result<()> {
	super::subscriptions::unsubscribe(data_dir, account, mailbox)
}

/// Subscribed mailboxes; INBOX is always subscribed.
pub fn list_subscribed(data_dir: &Path, account: &str) -> Vec<String> {
	super::subscriptions::list_subscribed(data_dir, account)
}

#[cfg(test)]
mod tests;
