//! Storing a message in a mailbox, whether or not it is selected: the staged
//! write, the directory sync that makes it durable, the UIDs given to what was
//! stored, and taking it back.

use std::path::Path;

use uuid::Uuid;

use super::{Flag, Snapshot, hierarchy, journal};
use crate::imap::changelog::{Change, Op};
use crate::imap::internal_date::InternalDate;
use crate::imap::threads;
use crate::storage::{MessageCrypto, write_sync};
use crate::util::mailbox_path;
use crate::util::path_component::{AccountName, FixedDir, MailboxName, MessageExt, message_file};

#[cfg(test)]
thread_local! {
	/// Test hook: makes [`sync_mailbox`] fail, as a directory the disk refuses to
	/// sync would.
	pub(crate) static FAIL_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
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
	let how = Arrival {
		date,
		filing: Filing::Delivered,
	};
	append_filed(data_dir, account, mailbox, flags, how, data, crypto).map(|(id, _)| id)
}

/// How the thread of an appended message is saved.
pub(crate) enum Filing<'a> {
	/// From its header, on a best effort.
	Delivered,
	/// The thread of this message, which it is a copy of. Never refused.
	CopyOf(Uuid),
	/// Before the message is stored, or the append fails.
	Required {
		source: Option<Uuid>,
		wait: &'a threads::Wait,
	},
}

/// When a message arrived and how its thread is saved.
pub(crate) struct Arrival<'a> {
	pub(crate) date: Option<InternalDate>,
	pub(crate) filing: Filing<'a>,
}

/// [`append_dated`] that also says how the thread is saved. The thread is
/// answered only when [`Filing::Required`] saved it.
pub(crate) fn append_filed(
	data_dir: &Path,
	account: &str,
	mailbox: &str,
	flags: &[Flag],
	how: Arrival<'_>,
	data: &[u8],
	crypto: &MessageCrypto,
) -> std::io::Result<(Uuid, Option<Uuid>)> {
	let mailbox = &*mailbox_path::canonical(mailbox);
	let stored = append_filed_unsynced(data_dir, account, mailbox, flags, how, data, crypto)?;
	// The message is reported as stored only once its name is durable; when the
	// sync fails the message is taken back, so the caller can retry.
	if let Err(error) = sync_mailbox(data_dir, account, mailbox) {
		remove_appended(data_dir, account, mailbox, &[stored.0], crypto);
		return Err(error);
	}
	// Queued for the search index after the write is durable, before the
	// caller answers OK. A failed queue write never fails the append.
	crate::search::queue::enqueue_for_account(data_dir, account, mailbox, stored.0);
	Ok(stored)
}

/// [`append_filed`] without the directory sync. The staged message is synced
/// before its rename, and its mod-sequence is stamped under the mailbox lock
/// that the rename runs under. The caller makes the rename and the stamp
/// durable with [`sync_mailbox`] after its last append, so a command that
/// stores many messages syncs the mailbox once.
pub(crate) fn append_filed_unsynced(
	data_dir: &Path,
	account: &str,
	mailbox: &str,
	flags: &[Flag],
	how: Arrival<'_>,
	data: &[u8],
	crypto: &MessageCrypto,
) -> std::io::Result<(Uuid, Option<Uuid>)> {
	let Arrival { date, filing } = how;
	let account = AccountName::new(account)?;
	let mailbox = &*mailbox_path::canonical(mailbox);
	let account_dir = MailboxName::new(mailbox)
		.map_err(|_| std::io::Error::other("invalid mailbox name"))?
		.messages_dir(&account, data_dir)?;
	let tmp_dir = account.root(data_dir)?.child(FixedDir::Tmp)?;
	let id = Uuid::now_v7();
	// Saved before anything is written: a reader that finds the message finds
	// its thread, and a required thread that fails leaves nothing behind.
	let mut thread = None;
	let name = account.as_str();
	match filing {
		Filing::Delivered => threads::stored(data_dir, name, mailbox, id, data, crypto),
		Filing::CopyOf(source) => threads::copied(data_dir, name, mailbox, id, source),
		Filing::Required { source, wait } => {
			let saved = threads::save(data_dir, name, id, source, data, crypto, wait);
			thread = Some(saved?);
		}
	}
	// Taken back if the message is not stored below, so the thread saved for
	// it leaves no record behind.
	let mut saved_thread = SavedThread {
		data_dir,
		account: name,
		id,
		crypto,
		armed: true,
	};
	let new_mailbox = !mailbox.eq_ignore_ascii_case("INBOX") && !account_dir.is_dir();
	let mut changes = Vec::with_capacity(3);
	if new_mailbox {
		changes = hierarchy::create_superiors(data_dir, &account, mailbox)?;
	}
	std::fs::create_dir_all(&account_dir)?;
	std::fs::create_dir_all(&tmp_dir)?;

	let tmp = message_file(&tmp_dir, id, MessageExt::Eml)?;
	write_sync(&tmp, &crypto.encode_for_account(account.as_str(), data)?)?;
	if let Some(date) = date {
		std::fs::File::options()
			.write(true)
			.open(&tmp)?
			.set_modified(date.time)?;
		crate::imap::internal_date::write_zone(&account_dir, id, date.zone)?;
	}
	// The flags file goes in first. The mod-sequence is stamped and the message
	// renamed into place under the mailbox lock: the rename is what makes the
	// message visible, and a reader that sees it finds its flags and its
	// mod-sequence in place.
	if !flags.is_empty()
		&& let Err(error) = crate::imap::flags::write_flags(&account_dir, id, flags)
	{
		let _ = std::fs::remove_file(&tmp);
		return Err(error);
	}
	let published = crate::imap::modseq::publish_new(data_dir, &account_dir, id, || {
		std::fs::rename(&tmp, message_file(&account_dir, id, MessageExt::Eml)?)
	});
	if let Err(error) = published {
		let _ = std::fs::remove_file(&tmp);
		if !flags.is_empty()
			&& let Ok(path) = message_file(&account_dir, id, MessageExt::Flags)
		{
			let _ = std::fs::remove_file(path);
		}
		return Err(error);
	}
	if new_mailbox {
		changes.push(Change::mailbox(Op::Created, mailbox));
	}
	changes.push(Change::email(Op::Created, id));
	changes.push(Change::mailbox(Op::Updated, mailbox));
	journal::note(data_dir, &account, &changes);
	saved_thread.armed = false;
	Ok((id, thread))
}

/// The thread saved for a message about to be stored. Dropping it while
/// still armed takes the thread back, so a failed append leaves no record.
struct SavedThread<'a> {
	data_dir: &'a Path,
	account: &'a str,
	id: Uuid,
	crypto: &'a MessageCrypto,
	armed: bool,
}

impl Drop for SavedThread<'_> {
	fn drop(&mut self) {
		if self.armed {
			threads::forget(self.data_dir, self.account, self.crypto, self.id);
		}
	}
}

/// The `(UIDVALIDITY, UID)` assigned to an appended message, for the UIDPLUS
/// `APPENDUID` response. `None` if the mailbox can no longer be opened or the
/// message has already vanished.
pub fn appenduid(
	data_dir: &Path,
	account: &str,
	mailbox: &str,
	id: Uuid,
	crypto: &MessageCrypto,
) -> Option<(u32, u32)> {
	// Opening the snapshot may write the mailbox index, whose sizes are the
	// plaintext sizes only with the key of the store.
	let snapshot = Snapshot::open(data_dir, account, mailbox, crypto).ok()?;
	let uid = snapshot.messages().find(|message| message.id == id)?.uid;
	Some((snapshot.uid_validity(), uid))
}

/// The `(UIDVALIDITY, UID)` of each message in `ids` in `mailbox`, in the order
/// of `ids`, all read from one opening of the mailbox. `None` when the mailbox
/// cannot be opened or one of the messages is not in it.
pub fn appenduids(
	data_dir: &Path,
	account: &str,
	mailbox: &str,
	ids: &[Uuid],
	crypto: &MessageCrypto,
) -> Option<(u32, Vec<u32>)> {
	// The opening writes the metadata index, which keeps each message's size.
	// The session's key gives the plaintext size; a disabled key would store
	// the size of the sealed file.
	let snapshot = Snapshot::open(data_dir, account, mailbox, crypto).ok()?;
	let uids: std::collections::HashMap<Uuid, u32> = snapshot
		.messages()
		.map(|message| (message.id(), message.uid))
		.collect();
	let found = ids
		.iter()
		.map(|id| uids.get(id).copied())
		.collect::<Option<Vec<u32>>>()?;
	Some((snapshot.uid_validity(), found))
}

/// Make what `append_filed_unsynced` wrote in `mailbox` durable: the
/// mod-sequence counter and stamps, and the names renamed into the mailbox,
/// with the directories above it up to `data_dir`. A command that stores many
/// messages calls this once, after its last append and before it removes what
/// the copies replace.
pub fn sync_mailbox(data_dir: &Path, account: &str, mailbox: &str) -> std::io::Result<()> {
	#[cfg(test)]
	{
		if FAIL_SYNC.with(std::cell::Cell::get) {
			return Err(std::io::Error::other("directory sync refused"));
		}
	}
	let account = AccountName::new(account)?;
	let mailbox = &*mailbox_path::canonical(mailbox);
	let account_dir = MailboxName::new(mailbox)
		.map_err(|_| std::io::Error::other("invalid mailbox name"))?
		.messages_dir(&account, data_dir)?;
	// The mod-sequence counter and stamps written without a sync, and the
	// message names, are made durable with one sync of the mailbox.
	// The syncs block the thread that makes them, so they hand the runtime
	// worker over. Every caller of this function goes through here.
	crate::util::blocking::may_block(|| -> std::io::Result<()> {
		crate::util::fs_walk::rooted_write::sync_deferred(data_dir, &account_dir)?;
		crate::storage::sync_up_to(&account_dir, data_dir)
	})
}

/// Take back messages [`append`] stored in `mailbox`, by id: a multi-message
/// write that stops half way calls this so the mailbox keeps none of the
/// copies it had written. Ids that are no longer there are ignored.
pub fn remove_appended(
	data_dir: &Path,
	account: &str,
	mailbox: &str,
	ids: &[Uuid],
	crypto: &MessageCrypto,
) {
	if ids.is_empty() {
		return;
	}
	let Ok(mut snapshot) = Snapshot::open(data_dir, account, mailbox, crypto) else {
		return;
	};
	let uids: Vec<u32> = snapshot
		.messages()
		.filter(|message| ids.contains(&message.id))
		.map(|message| message.uid)
		.collect();
	if let Err(error) = snapshot.remove_uids_unarchived(&uids) {
		tracing::warn!(%error, "cannot take back the copies of a failed multi-message write");
	}
}
