//! Joining two folders of markers into one without losing a block.

use std::io;
use std::path::Path;

use super::super::{Suppressed, parse_marker, write_marker};

/// How long an entry blocks, to compare two of them: the end of its lifetime
/// (never for an entry added by hand or an automatic one with none), and
/// then whether it was added by hand, which wins a tie.
fn lasting(entry: &Suppressed) -> (u64, bool) {
	let end = if entry.automatic {
		entry.until.unwrap_or(u64::MAX)
	} else {
		u64::MAX
	};
	(end, !entry.automatic)
}

/// The marker at `path`, with its text. A file that is not there is `None`;
/// one that cannot be read, or that holds no entry, is an error.
fn read_marker(path: &Path) -> io::Result<Option<(String, Suppressed)>> {
	let text = match std::fs::read_to_string(path) {
		Ok(text) => text,
		Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
		Err(error) => return Err(error),
	};
	let entry = parse_marker(&text).ok_or_else(|| {
		io::Error::new(
			io::ErrorKind::InvalidData,
			"a suppression marker is not a readable entry",
		)
	})?;
	Ok(Some((text, entry)))
}

/// Write into the folder `into` every marker of the folder `from` that it
/// lacks. When both hold the address, the entry that blocks longer stays; an
/// entry added by hand beats an automatic one with the same end. Each marker
/// is written whole in one rename and `from` is not touched, so an error
/// leaves nothing half done and the call can be repeated. A marker that
/// cannot be read or written stops it.
pub(super) fn merge_markers(data_dir: &Path, from: &Path, into: &Path) -> io::Result<()> {
	for entry in crate::util::fs_walk::rooted::read_dir(data_dir, from)? {
		let entry = entry?;
		// A staging file a crash left (`.<name>.<id>.tmp`) is not a marker.
		let staging = entry
			.file_name()
			.to_str()
			.is_none_or(|name| name.starts_with('.'));
		if staging || !entry.file_type()?.is_file() {
			continue;
		}
		let Some((text, incoming)) = read_marker(&entry.path())? else {
			continue;
		};
		let target = into.join(entry.file_name());
		let replaces = match read_marker(&target)? {
			None => true,
			Some((_, existing)) => lasting(&incoming) > lasting(&existing),
		};
		if replaces {
			write_marker(&target, text)?;
		}
	}
	Ok(())
}
