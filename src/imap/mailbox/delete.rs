//! Deleting a mailbox: its messages go through the archive removal, then the
//! folder goes once it is empty.

use std::path::Path;

use crate::imap::archive;
use crate::imap::changelog::{Change, Op};
use crate::util::mailbox_path;
use crate::util::path_component::{AccountName, MailboxName};
use crate::util::path_containment::contained_child;

use super::{hierarchy, journal};

/// Delete a mailbox and its messages. INBOX cannot be deleted, and neither
/// can a mailbox with children: the answer carries `[HASCHILDREN]` (RFC 9051
/// §6.3.5, §7.1). With `retention_days` above `0` each message is archived
/// rather than deleted, see [`archive::remove_folder`]; when one cannot be
/// archived the folder stays with the messages not yet taken.
///
/// The work takes the folder's lock and moves files, so it runs under
/// [`crate::util::blocking::may_block`] and never stalls the async runtime.
pub fn delete(
	data_dir: &Path,
	account: &str,
	mailbox: &str,
	retention_days: u64,
) -> std::io::Result<()> {
	crate::util::blocking::may_block(|| delete_inner(data_dir, account, mailbox, retention_days))
}

fn delete_inner(
	data_dir: &Path,
	account: &str,
	mailbox: &str,
	retention_days: u64,
) -> std::io::Result<()> {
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
	let account_root = account_name.root(data_dir)?;
	let messages = contained_child(&dir, "new")?;
	let (taken, result) = archive::remove_folder(
		&account_root,
		&dir,
		&messages,
		&mailbox,
		retention_days,
		archive::current_unix_time(),
	);
	// What left the account leaves the search index, also when the folder stayed.
	for id in &taken {
		crate::search::queue::remove_for_account(data_dir, account_name.as_str(), *id);
	}
	result?;
	journal::note(
		data_dir,
		&account_name,
		&[Change::mailbox(Op::Destroyed, &mailbox)],
	);
	crate::imap::special_use::roles::forget(data_dir, account_name.as_str(), &mailbox);
	Ok(())
}
