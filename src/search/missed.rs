//! The mailboxes a rebuild could not open, one name per line in
//! `<index dir>/rebuild.missed`. While there is one the job stays owed: a
//! search reads those mailboxes itself, and a pass tries them again every
//! [`RETRY`].

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::segments;
use super::{MessageKey, SearchError};
use crate::storage::MessageCrypto;
use crate::util::fs_walk::{rooted, rooted_write};
use crate::util::path_component::AccountRoot;

pub(super) const NAMES: &str = "rebuild.missed";
/// Present while the only work left is to try those mailboxes again.
pub(super) const WAITING: &str = "rebuild.waiting";
/// The time between two tries, counted from the last write of [`NAMES`].
pub(super) const RETRY: Duration = Duration::from_secs(5 * 60);

fn path(root: &Path) -> PathBuf {
	segments::dir(root).join(NAMES)
}

/// The names noted, empty when there is none.
pub(super) fn names(root: &Path) -> Result<Vec<String>, SearchError> {
	match rooted::read_to_string(root, path(root)) {
		Ok(text) => Ok(text.lines().map(str::to_string).collect()),
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
		Err(error) => Err(error.into()),
	}
}

/// Replace the names, which also starts the wait for the next try. No name
/// removes the file.
pub(super) fn write(root: &Path, names: &[String]) -> Result<(), SearchError> {
	if names.is_empty() {
		return match rooted_write::remove_file(root, &path(root)) {
			Ok(()) => Ok(()),
			Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
			Err(error) => Err(error.into()),
		};
	}
	let text: String = names.iter().map(|name| format!("{name}\n")).collect();
	rooted_write::write_atomic(root, &path(root), text.as_bytes())?;
	Ok(())
}

/// Whether the names are old enough to be tried again.
pub(super) fn due(root: &Path) -> bool {
	rooted_write::metadata(root, &path(root))
		.and_then(|metadata| metadata.modified())
		.ok()
		.and_then(|written| written.elapsed().ok())
		.is_none_or(|age| age >= RETRY)
}

/// Whether a pass has nothing to do until the next try.
pub(super) fn idle(root: &Path) -> bool {
	segments::marker_exists(root, WAITING) && !due(root)
}

/// The size of the names file, 0 when there is none.
pub(super) fn bytes(root: &Path) -> Result<u64, SearchError> {
	match rooted_write::metadata(root, &path(root)) {
		Ok(names) => Ok(names.len()),
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
		Err(error) => Err(error.into()),
	}
}

/// The messages of the mailboxes the pending job could not open, read now so a
/// search scans them. `None` when one still does not open or is gone under
/// that name, when they hold more than `most` messages, or past `deadline`:
/// only a scan of every message is then complete.
pub(super) fn unopened(
	root: &AccountRoot,
	crypto: &MessageCrypto,
	most: usize,
	deadline: Instant,
) -> Option<Vec<MessageKey>> {
	let (data_dir, account) = (root.data_dir(), root.name());
	let mut ids = Vec::new();
	for mailbox in names(root.as_path()).ok()? {
		let mut messages = Vec::new();
		let read = Instant::now() < deadline
			&& crate::imap::mailbox::exists(data_dir, account, &mailbox)
			&& super::rebuild::read_mailbox(data_dir, account, &mailbox, crypto, &mut messages);
		if !read || messages.len() > most - ids.len() {
			return None;
		}
		ids.extend(messages.iter().map(|queued| queued.id));
	}
	Some(ids)
}
