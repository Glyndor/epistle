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

/// What a marker file holds.
enum Marker {
	/// There is no such file.
	Absent,
	/// The file is there and holds no entry: empty, cut short or not text.
	Unreadable,
	/// The text of the file and the entry it holds.
	Entry(String, Suppressed),
}

/// The marker at `path`. A file that is not there is `Absent`; one that is
/// there and holds no entry is `Unreadable`; only a failure to read it
/// (permissions, disk) is an error.
fn read_marker(path: &Path) -> io::Result<Marker> {
	let text = match std::fs::read_to_string(path) {
		Ok(text) => text,
		Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Marker::Absent),
		Err(error) if error.kind() == io::ErrorKind::InvalidData => return Ok(Marker::Unreadable),
		Err(error) => return Err(error),
	};
	Ok(match parse_marker(&text) {
		Some(entry) => Marker::Entry(text, entry),
		None => Marker::Unreadable,
	})
}

/// Write into the folder `into` every marker of the folder `from` that it
/// lacks. When both hold the address, the entry that blocks longer stays; an
/// entry added by hand beats an automatic one with the same end. Each marker
/// is written whole in one rename and `from` is not touched, so an error
/// leaves nothing half done and the call can be repeated. A marker that
/// holds no entry is left where it is, in `from`, and logged by its file
/// name: it does not stop the merge, its bytes are copied over when the
/// destination has no marker for that address (a lookup of it is refused, so
/// the address stays blocked), and the folder `from`, which the caller retires
/// to `orphans/`, keeps the original for the operator. A marker that cannot be
/// read for another reason, or written, stops the merge.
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
		let target = into.join(entry.file_name());
		let Marker::Entry(text, incoming) = read_marker(&entry.path())? else {
			// Its bytes go over as they are when the destination has nothing
			// for the address: a lookup of an unreadable marker is refused, so
			// the address stays blocked and the folder can still be retired.
			tracing::warn!(
				marker = ?entry.file_name(),
				"a suppression marker holds no entry and was copied as it is"
			);
			if matches!(read_marker(&target)?, Marker::Absent) {
				write_marker(&target, std::fs::read(entry.path())?)?;
			}
			continue;
		};
		let replaces = match read_marker(&target)? {
			Marker::Absent => true,
			Marker::Entry(_, existing) => lasting(&incoming) > lasting(&existing),
			Marker::Unreadable => {
				tracing::warn!(
					marker = ?entry.file_name(),
					"a suppression marker of the destination holds no entry and was not replaced"
				);
				false
			}
		};
		if replaces {
			write_marker(&target, text)?;
		}
	}
	Ok(())
}
