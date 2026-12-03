//! The id IMAP announces for a mailbox (`MAILBOXID`, RFC 8474 OBJECTID).
//!
//! Each mailbox keeps one UUID v7 in `.mailbox-id`, next to its
//! `.uidvalidity`. The file is written the first time the id is asked for,
//! and never again: it stays through restarts and through a rename (the file
//! moves with its folder), and it goes with the folder when the mailbox is
//! deleted, so a mailbox created again under the same name gets another id.
//!
//! Every place that announces a mailbox id goes through `announce`, and
//! code outside IMAP (JMAP) asks for the same value with `mailbox_id`.

use crate::util::fs_walk::{rooted, rooted_write};
use crate::util::path_component::{AccountName, AccountRoot, StateFile, state_file};
use std::path::Path;
use uuid::Uuid;

/// The id of the mailbox whose messages directory is `account_dir`, written
/// on first use. `account_root` is the account the mailbox belongs to.
///
/// A mailbox without a directory yet (an INBOX that never received mail), or
/// one whose file cannot be written or read back, gets an id that is not
/// recorded, so the next call answers with another one.
pub(super) fn read_or_init(account_dir: &Path, account_root: &AccountRoot) -> Uuid {
	let Ok(path) = state_file(account_dir, StateFile::MailboxId) else {
		return Uuid::now_v7();
	};
	if let Some(id) = read(account_root, &path) {
		return id;
	}
	let fresh = Uuid::now_v7();
	if !rooted_write::metadata(account_root.data_dir(), account_dir)
		.is_ok_and(|found| found.is_dir())
	{
		return fresh;
	}
	// Two sessions opening one new mailbox race for the name: the one that
	// loses reads what the winner wrote.
	let created = rooted_write::create_if_absent(
		account_root.data_dir(),
		&path,
		fresh.hyphenated().to_string().as_bytes(),
	);
	match created {
		Ok(false) => read(account_root, &path).unwrap_or(fresh),
		Ok(true) | Err(_) => fresh,
	}
}

/// The id of `mailbox` of `account` as IMAP announces it. This is the one
/// function that answers it, for IMAP and for any other protocol that shows
/// the same mailbox. A mailbox that has no directory yet answers an id that is
/// not recorded, as `read_or_init` does.
pub fn mailbox_id(data_dir: &Path, account: &str, mailbox: &str) -> std::io::Result<String> {
	let account = AccountName::new(account)?;
	let dir = crate::imap::mailbox::mailbox_dir(data_dir, account.as_str(), mailbox)
		.ok_or_else(|| std::io::Error::other("invalid mailbox name"))?;
	let root = account.root(data_dir)?;
	let dir = rooted::check_directories(data_dir, &dir)?;
	Ok(announce(read_or_init(&dir, &root)))
}

/// The text IMAP sends for `id`: the UUID without hyphens, in lower case.
///
/// That is 32 characters of `[0-9a-f]`, inside the `objectid` alphabet and
/// length of RFC 8474 (1 to 255 of letters, digits, `_` and `-`). It carries
/// no prefix. The id the server sent before this one was `M` followed by the
/// UIDVALIDITY, so a client that kept that value sees a new mailbox and reads
/// it again.
pub(crate) fn announce(id: Uuid) -> String {
	id.simple().to_string()
}

fn read(account_root: &AccountRoot, path: &Path) -> Option<Uuid> {
	let text = rooted::read_to_string(account_root.data_dir(), path).ok()?;
	Uuid::parse_str(text.trim()).ok().filter(|id| !id.is_nil())
}

#[cfg(test)]
mod tests;
