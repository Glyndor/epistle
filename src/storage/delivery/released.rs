//! The local copy of a released held submission: its name depends only on the
//! submission, the account and the mailbox, so a release that is done again
//! finds the copy instead of storing a second one.

use std::path::PathBuf;

use uuid::Uuid;

use super::{LocalDelivery, io};
use crate::util::path_component::{AccountName, MailboxName, MessageExt, message_file};
use crate::util::path_containment::contained_child;

/// The id of the copy of the held submission `held` in `mailbox` of
/// `account`: a version 7 UUID with the time of `held`, and the rest from
/// SHA-256 over `held`, the account (its identifier, or its name when it has
/// none) and the mailbox.
pub(super) fn copy_id(held: Uuid, account: &str, mailbox: &str) -> Uuid {
	let owner = crate::directory_store::current_id(account)
		.map_or_else(|| account.to_string(), |id| id.to_string());
	copy_id_for(held, &owner, mailbox)
}

/// [`copy_id`] with the owner already spelled: an identifier, or the name of
/// an account that has none.
fn copy_id_for(held: Uuid, owner: &str, mailbox: &str) -> Uuid {
	let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
	digest.update(held.as_bytes());
	digest.update(owner.as_bytes());
	digest.update(&[0]);
	digest.update(mailbox.as_bytes());
	let digest = digest.finish();
	let mut bytes = *held.as_bytes();
	bytes[6..].copy_from_slice(&digest.as_ref()[..10]);
	// The version and variant bits of a UUID version 7.
	bytes[6] = (bytes[6] & 0x0f) | 0x70;
	bytes[8] = (bytes[8] & 0x3f) | 0x80;
	Uuid::from_bytes(bytes)
}

impl LocalDelivery {
	/// The folder a delivery to `mailbox` (INBOX when `None`) goes to, and its
	/// directory.
	pub(super) fn mailbox_base(
		&self,
		account: &AccountName<'_>,
		mailbox: Option<&str>,
	) -> std::io::Result<(Option<String>, PathBuf)> {
		let account_dir = account.root(&self.data_dir)?;
		let target = mailbox.map(|name| {
			self.folders
				.delivery_target(&self.data_dir, account.as_str(), name)
		});
		// INBOX is the account root; named mailboxes live under folders/.
		let folder = match target.as_deref() {
			Some(name) => MailboxName::new(name)?.folder_dir(account, &self.data_dir)?,
			None => None,
		};
		let base = folder.unwrap_or_else(|| account_dir.as_path().to_path_buf());
		Ok((target, base))
	}

	/// The id of the copy of `held` in `mailbox` of `account`, and whether that
	/// mailbox holds it. Only that mailbox is looked at. A copy found is made
	/// durable, since the delivery that stored it may have stopped before it
	/// did.
	pub(super) fn released_copy(
		&self,
		held: Uuid,
		account: &str,
		mailbox: Option<&str>,
	) -> std::io::Result<(Uuid, bool)> {
		let account = AccountName::new(account)?;
		let (target, base) = self.mailbox_base(&account, mailbox)?;
		let name = target
			.as_deref()
			.filter(|name| !name.eq_ignore_ascii_case("INBOX"))
			.unwrap_or("INBOX");
		let id = copy_id(held, account.as_str(), name);
		// A copy stored before the account had an identifier is named from its
		// name alone: it is found too once the account has one.
		let named = copy_id_for(held, account.as_str(), name);
		let new_dir = contained_child(&base, "new")?;
		for candidate in [id, named] {
			let path = message_file(&new_dir, candidate, MessageExt::Eml)?;
			match std::fs::symlink_metadata(path) {
				Ok(_) => {
					io::sync_up_to(&new_dir, &self.data_dir)?;
					return Ok((candidate, true));
				}
				Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
				Err(error) => return Err(error),
			}
		}
		Ok((id, false))
	}
}
