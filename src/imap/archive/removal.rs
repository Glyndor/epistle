//! The removal of stored messages. A client removal takes a message's files
//! away through [`remove_message`], and a removed folder goes through
//! [`remove_folder`], which takes its messages the same way.
//!
//! Under `[storage] deleted_retention_days` the files are archived
//! ([`archive_message`]); otherwise they are deleted at once.

use std::collections::HashSet;
use std::path::Path;

use uuid::Uuid;

use super::archive_message;
use crate::imap::changelog::{self, Change, Op};
use crate::util::fs_walk::rooted_write;
use crate::util::path_component::{AccountRoot, MessageExt, message_file};

/// The most messages a folder removal takes away before it looks again.
const FOLDER_STEP: usize = 500;

/// Remove the stored message `id` of the mailbox whose messages are in
/// `messages_dir`. With `retention_days` above `0` the files are archived,
/// and a failed archive leaves the message on disk and returns the error.
/// Returns `false` when the message body was gone already.
pub fn remove_message(
	account_root: &AccountRoot,
	messages_dir: &Path,
	mailbox: &str,
	id: Uuid,
	retention_days: u64,
	now: u64,
) -> std::io::Result<bool> {
	if retention_days > 0 {
		if let Err(error) = archive_message(account_root, messages_dir, mailbox, id, now) {
			// The message stays on disk: it is not announced as gone while its
			// file is still there.
			tracing::error!(
				%error,
				account_root = %crate::log_id::path(account_root.as_path()),
				mailbox = %mailbox,
				"could not archive a removed message; leaving it on disk",
			);
			return Err(error);
		}
		return Ok(true);
	}
	delete_files(account_root, messages_dir, id)
}

/// Delete a message's `.eml` and its sidecars. Returns `false` when the
/// message file was gone already.
fn delete_files(
	account_root: &AccountRoot,
	messages_dir: &Path,
	id: Uuid,
) -> std::io::Result<bool> {
	let root = account_root.data_dir();
	let eml = message_file(messages_dir, id, MessageExt::Eml)?;
	let removed = match rooted_write::remove_file(root, &eml) {
		Ok(()) => true,
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
		Err(error) => return Err(error),
	};
	for ext in [
		MessageExt::Flags,
		MessageExt::Uid,
		MessageExt::Modseq,
		MessageExt::Zone,
	] {
		if let Ok(path) = message_file(messages_dir, id, ext) {
			let _ = rooted_write::remove_file(root, &path);
		}
	}
	Ok(removed)
}

/// Remove the mailbox folder `folder_dir`, whose messages are in
/// `messages_dir`. The messages go through [`remove_message`] in steps of at
/// most `FOLDER_STEP`, each step recorded in the change journal as it is
/// taken. The folder itself goes only once no message is left in it, checked
/// under the mailbox lock.
///
/// Returns the ids of the messages taken away, and the failure that stopped
/// the removal, if any. A failure leaves every message not yet taken where it
/// was, and the folder with them; a second removal finishes the work.
pub fn remove_folder(
	account_root: &AccountRoot,
	folder_dir: &Path,
	messages_dir: &Path,
	mailbox: &str,
	retention_days: u64,
	now: u64,
) -> (Vec<Uuid>, std::io::Result<()>) {
	let root = account_root.data_dir();
	let mut taken: Vec<Uuid> = Vec::new();
	let mut seen: HashSet<Uuid> = HashSet::new();
	let mut made_messages_dir = false;
	loop {
		let listed = match crate::imap::mailbox::journal::message_ids(root, messages_dir) {
			Ok(listed) => listed,
			Err(error) => return (taken, Err(error)),
		};
		if listed.is_empty() {
			// A message published by a delivery needs the mailbox lock, so one
			// that arrives after this check finds the folder gone and fails.
			let _lock = match crate::imap::modseq::lock(root, messages_dir) {
				Ok(lock) => lock,
				// A mailbox without its messages folder: make that one folder,
				// once, and take the lock in it.
				Err(error)
					if error.kind() == std::io::ErrorKind::NotFound
						&& !made_messages_dir
						&& rooted_write::metadata(root, folder_dir).is_ok() =>
				{
					made_messages_dir = true;
					if let Err(error) = rooted_write::create_dir(root, messages_dir) {
						return (taken, Err(error));
					}
					continue;
				}
				Err(error) => return (taken, Err(error)),
			};
			match crate::imap::mailbox::journal::message_ids(root, messages_dir) {
				Ok(still) if still.is_empty() => {
					return (taken, std::fs::remove_dir_all(folder_dir));
				}
				Ok(_) => continue,
				Err(error) => return (taken, Err(error)),
			}
		}
		if listed.iter().any(|id| seen.contains(id)) {
			let error = std::io::Error::other("a removed message is still in its folder");
			return (taken, Err(error));
		}
		let mut changes = Vec::new();
		let mut failure = None;
		for id in listed.into_iter().take(FOLDER_STEP) {
			match remove_message(account_root, messages_dir, mailbox, id, retention_days, now) {
				Ok(removed) => {
					seen.insert(id);
					taken.push(id);
					if removed {
						changes.push(Change::email(Op::Destroyed, id));
					}
				}
				Err(error) => {
					failure = Some(error);
					break;
				}
			}
		}
		if !changes.is_empty() {
			changelog::note(account_root.as_path(), &changes);
		}
		if let Some(error) = failure {
			return (taken, Err(error));
		}
	}
}
