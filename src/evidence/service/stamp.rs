//! What tells the service that `policy.json` is not the file it last read:
//! its length, modification time and inode, one `stat` away. A policy is
//! written through a rename, so a new file has a new inode even when it has
//! the length and the second of the old one.

use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// The state of `policy.json` as `stat` sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Stamp {
	/// There is no file: the defaults apply.
	Absent,
	/// The file: length, modification time (seconds and nanoseconds), inode.
	Present(u64, i64, i64, u64),
	/// `stat` failed in some other way. It differs from every other state, so
	/// the service goes and reads the file once, and finds out why; while
	/// `stat` keeps failing it does not read again at every message.
	Unreadable,
}

impl Stamp {
	/// The stamp of the policy file under `evidence_root`.
	pub(super) fn of(evidence_root: &Path) -> Stamp {
		match std::fs::metadata(evidence_root.join("policy.json")) {
			Ok(meta) => Stamp::Present(meta.len(), meta.mtime(), meta.mtime_nsec(), meta.ino()),
			Err(error) if error.kind() == std::io::ErrorKind::NotFound => Stamp::Absent,
			Err(_) => Stamp::Unreadable,
		}
	}

	/// Whether a file that was stamped `self` when it was read is still the
	/// one `now` describes.
	pub(super) fn unchanged_since(self, now: Stamp) -> bool {
		self == now
	}
}
