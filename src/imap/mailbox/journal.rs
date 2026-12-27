//! Glue between mailbox operations and the account's JMAP change journal
//! ([`crate::imap::changelog`]).

use std::path::Path;

use uuid::Uuid;

use crate::imap::changelog::{self, Change};
use crate::util::path_component::AccountName;

/// Record `changes` for `account`, best-effort.
pub(crate) fn note(data_dir: &Path, account: &AccountName<'_>, changes: &[Change]) {
	if let Ok(root) = account.root(data_dir) {
		changelog::note(root.as_path(), changes);
	}
}

/// The ids of the messages in a mailbox's `new/` directory.
///
/// A missing directory holds no messages. Any other failure of the listing, or
/// of one of its entries, is returned: a folder that cannot be listed is not an
/// empty one.
pub(crate) fn message_ids(root: &Path, messages_dir: &Path) -> std::io::Result<Vec<Uuid>> {
	let entries = match crate::util::fs_walk::rooted::read_dir(root, messages_dir) {
		Ok(entries) => entries,
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
		Err(error) => return Err(error),
	};
	let mut ids = Vec::new();
	for entry in entries {
		let entry = entry?;
		let name = entry.file_name();
		if let Some(id) = name
			.to_str()
			.and_then(|name| name.strip_suffix(".eml"))
			.and_then(|stem| Uuid::parse_str(stem).ok())
		{
			ids.push(id);
		}
	}
	Ok(ids)
}
