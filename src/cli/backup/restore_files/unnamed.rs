//! Refuse an archive that would lay mail down where no account reaches it.

use std::ffi::OsStr;
use std::io;
use std::path::Path;

use crate::directory_store::AccountId;
use crate::util::path_component::{
	ASIDE, BY_ID, CONTAINER_MARK, NAME_RECORD, is_container, linked_id,
};

/// Refuse a moved account folder that comes without the mark of its container
/// or the record of its name: nothing would link it to an account again, and
/// its mail would be restored out of sight. So would mail in a folder of the
/// container that no identifier names.
pub(super) fn refuse_unnamed_folders(paths: &[&Path], data_dir: &Path) -> io::Result<()> {
	let all: std::collections::HashSet<&Path> = paths.iter().copied().collect();
	let container = Path::new("accounts").join(BY_ID);
	// Without the mark, `accounts/by-id` is the folder of an account so named.
	let marked = all.contains(container.join(CONTAINER_MARK).as_path())
		|| is_container(&data_dir.join("accounts"), BY_ID);
	for path in paths {
		let Ok(below) = path.strip_prefix(&container) else {
			continue;
		};
		let mut parts = below.components();
		let (Some(folder), Some(_)) = (parts.next(), parts.next()) else {
			continue;
		};
		let folder = folder.as_os_str();
		if !folder
			.to_str()
			.map(|name| name.split_once(ASIDE).map_or(name, |(id, _)| id))
			.is_some_and(|id| id.parse::<AccountId>().is_ok())
		{
			if marked && path.extension() == Some(OsStr::new("eml")) {
				return Err(io::Error::other(format!(
					"the archive holds {}: no account folder is named so, and restored, \
					 its mail could not be reached",
					path.display()
				)));
			}
			continue;
		}
		let needed = [
			container.join(CONTAINER_MARK),
			container.join(folder).join(NAME_RECORD),
		];
		if let Some(missing) = needed.iter().find(|file| !all.contains(file.as_path())) {
			return Err(io::Error::other(format!(
				"the archive holds an account folder under accounts/{BY_ID} but not {}: \
				 restored, its mail could not be reached",
				missing.display()
			)));
		}
	}
	Ok(())
}

/// Refuse a moved account folder whose record the server could not read, or
/// that is recorded under a name the data folder already links to another
/// folder: the account would not reach it. `records` are the members of the
/// archive that record a name, with the name read from them.
pub(in crate::cli::backup) fn refuse_taken_names(
	records: &[(&str, Option<&str>)],
	data_dir: &Path,
) -> io::Result<()> {
	let container = Path::new("data/accounts").join(BY_ID);
	for &(member, name) in records {
		let path = Path::new(member);
		let Some(folder) = path.parent().and_then(|p| p.strip_prefix(&container).ok()) else {
			continue;
		};
		let Some(folder) = folder.to_str() else {
			continue;
		};
		let id = folder.split_once(ASIDE).map_or(folder, |(id, _)| id);
		if id.parse::<AccountId>().is_err() {
			continue;
		}
		let Some(name) = name else {
			return Err(io::Error::other(format!(
				"the archive holds data/accounts/{BY_ID}/{folder}: its record names no account, \
				 and restored, its mail could not be reached"
			)));
		};
		// A folder set aside is not the one its account is linked to.
		if folder != id {
			continue;
		}
		let linked = linked_id(&data_dir.join("accounts").join(name));
		if linked.is_some_and(|linked| linked != id) {
			return Err(io::Error::other(format!(
				"the archive holds data/accounts/{BY_ID}/{id}: the account it records already has another folder, and restored, its mail could not be reached"
			)));
		}
	}
	Ok(())
}
