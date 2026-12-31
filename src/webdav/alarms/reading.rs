//! The calendar objects of an account as a scan reads them: through the rooted
//! walk, which leaves links and special files out, one at a time, and no larger
//! than CalDAV lets one be.

use std::io::{self, Read};
use std::path::{Path, PathBuf};

use super::bounds::first_unread_object;
use crate::util::fs_walk::rooted;
use crate::webdav::report_bounds::MAX_RESOURCE_BYTES;

/// The calendar collections of the account whose root is `root`, its
/// `dav/calendar` and every marked collection directly under `dav`, each with
/// the paths of its `.ics` objects.
pub(super) fn calendars(root: &Path) -> Vec<(PathBuf, Vec<PathBuf>)> {
	let Ok(entries) = rooted::read_dir(root, root.join("dav")) else {
		return Vec::new();
	};
	entries
		.flatten()
		.filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
		.map(|entry| entry.path())
		.filter(|path| {
			path.file_name().is_some_and(|name| name == "calendar")
				|| crate::webdav::caldav::is_calendar(path)
		})
		.map(|calendar| {
			let objects = objects(root, &calendar);
			(calendar, objects)
		})
		.collect()
}

fn objects(root: &Path, calendar: &Path) -> Vec<PathBuf> {
	let Ok(entries) = rooted::read_dir(root, calendar) else {
		return Vec::new();
	};
	entries
		.flatten()
		.map(|entry| entry.path())
		.filter(|path| path.extension().is_some_and(|ext| ext == "ics"))
		.collect()
}

/// The text of the object at `path`. One that cannot be read, or is over the
/// size of a CalDAV object, is logged once on the day `day` and left out; one
/// that is gone since it was listed is left out without a word.
pub(super) fn object(root: &Path, account: &str, path: &Path, day: i64) -> Option<String> {
	match read(root, path) {
		Ok(text) => Some(text),
		Err(error) if error.kind() == io::ErrorKind::NotFound => None,
		Err(error) => {
			let name = path.file_name().unwrap_or_default().to_string_lossy();
			if first_unread_object(&format!("{account}/{name}"), day) {
				tracing::warn!(
					%account,
					object = %name.escape_debug(),
					%error,
					"a calendar object is not read: its alarms are not sent"
				);
			}
			None
		}
	}
}

fn read(root: &Path, path: &Path) -> io::Result<String> {
	let mut text = String::new();
	rooted::open(root, path)?
		.take(MAX_RESOURCE_BYTES + 1)
		.read_to_string(&mut text)?;
	if text.len() as u64 > MAX_RESOURCE_BYTES {
		return Err(io::Error::new(
			io::ErrorKind::InvalidData,
			"over the size of a calendar object",
		));
	}
	Ok(text)
}
