//! Lists the stored messages of a mailbox folder. A delivery writes side files
//! (such as `<id>.modseq`) next to each message, so a test must choose the
//! messages by extension and not take the first entry the file system returns.

use std::path::{Path, PathBuf};

/// The `.eml` messages in `folder`, sorted by name. A missing folder is empty.
pub(crate) fn stored_messages(folder: &Path) -> Vec<PathBuf> {
	let Ok(entries) = std::fs::read_dir(folder) else {
		return Vec::new();
	};
	let mut messages: Vec<PathBuf> = entries
		.flatten()
		.map(|entry| entry.path())
		.filter(|path| path.extension().is_some_and(|ext| ext == "eml"))
		.collect();
	messages.sort();
	messages
}
