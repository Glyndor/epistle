//! The id IMAP announces for a mailbox (`MAILBOXID`, RFC 8474 OBJECTID).
//!
//! Each mailbox keeps one UUID v4 in `.mailbox-id`, next to its
//! `.uidvalidity`. The file is written the first time the id is asked for,
//! and never again, and one that is damaged is an error, not a new id: it stays through restarts and through a rename (the file
//! moves with its folder), and it goes with the folder when the mailbox is
//! deleted, so a mailbox created again under the same name gets another id.
//!
//! Every place that announces a mailbox id goes through `announce`, and
//! code outside IMAP (JMAP) asks for the same value with `mailbox_id`.

use crate::util::fs_walk::{rooted, rooted_write};
use crate::util::path_component::{AccountName, AccountRoot, StateFile, state_file};
use std::io;
use std::path::Path;
use uuid::Uuid;

/// The id of the mailbox whose messages directory is `account_dir`, written
/// on first use. `account_root` is the account the mailbox belongs to.
///
/// Only a missing file is created. A file that cannot be read, or that does
/// not hold a UUID, is an error and is left as it is, and so is a mailbox
/// without a directory: an id that is not recorded would be another one on the
/// next call, so none is ever announced.
pub(super) fn read_or_init(account_dir: &Path, account_root: &AccountRoot) -> io::Result<Uuid> {
	let path = state_file(account_dir, StateFile::MailboxId)?;
	match read(account_root, &path) {
		Ok(id) => return Ok(id),
		Err(error) if error.kind() == io::ErrorKind::NotFound => {}
		Err(error) => return Err(error),
	}
	if !rooted_write::metadata(account_root.data_dir(), account_dir)?.is_dir() {
		return Err(io::Error::new(
			io::ErrorKind::NotFound,
			"the mailbox has no directory",
		));
	}
	let fresh = Uuid::new_v4();
	// Two sessions opening one new mailbox race for the name: the one that
	// loses reads what the winner wrote.
	let created = rooted_write::create_if_absent(
		account_root.data_dir(),
		&path,
		fresh.hyphenated().to_string().as_bytes(),
	)?;
	if created {
		Ok(fresh)
	} else {
		read(account_root, &path)
	}
}

/// The id of `mailbox` of `account` as IMAP announces it. This is the one
/// function that answers it, for IMAP and for any other protocol that shows
/// the same mailbox. It fails where `read_or_init` fails.
pub fn mailbox_id(data_dir: &Path, account: &str, mailbox: &str) -> std::io::Result<String> {
	let account = AccountName::new(account)?;
	let dir = crate::imap::mailbox::mailbox_dir(data_dir, account.as_str(), mailbox)
		.ok_or_else(|| std::io::Error::other("invalid mailbox name"))?;
	let root = account.root(data_dir)?;
	let dir = rooted::check_directories(data_dir, &dir)?;
	Ok(announce(read_or_init(&dir, &root)?))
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

/// The id stored in `path`: `NotFound` when there is no file, `InvalidData`
/// when the file does not hold a non-nil UUID.
fn read(account_root: &AccountRoot, path: &Path) -> io::Result<Uuid> {
	let text = rooted::read_to_string(account_root.data_dir(), path)?;
	Uuid::parse_str(text.trim())
		.ok()
		.filter(|id| !id.is_nil())
		.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "the mailbox id file is invalid"))
}

#[cfg(test)]
mod tests;
