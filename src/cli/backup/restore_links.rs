//! The links of the account folders that a restore laid down.

use std::collections::HashSet;
use std::path::Path;

use crate::directory_store::account_layout;
use crate::util::path_component::BY_ID;

/// Link the account folders that the restored entries carry. A folder of the
/// archive that is still linked to nothing at the end is an error: its files are
/// in place, and a start of the server finishes the link.
pub(super) fn link_restored<'a>(
	data_dir: &Path,
	members: impl Iterator<Item = &'a str>,
) -> Result<(), String> {
	let marker = format!("accounts/{BY_ID}/");
	let restored: HashSet<String> = members
		.filter_map(|name| name.split_once(marker.as_str()))
		.filter_map(|(_, rest)| rest.split('/').next())
		.map(str::to_string)
		.collect();
	let relinked = account_layout::relink_recorded(data_dir).map_err(|error| error.to_string());
	let found = account_layout::unlinked_owed(data_dir);
	let check = found.as_ref().err().map(|error| error.to_string());
	let left: Vec<String> = found
		.unwrap_or_default()
		.iter()
		.filter(|(_, path)| {
			path.file_name()
				.and_then(|id| id.to_str())
				.is_some_and(|id| restored.contains(id))
		})
		.map(|(name, path)| format!("{name} ({})", path.display()))
		.collect();
	let cause = relinked.err().or(check);
	if cause.is_none() && left.is_empty() {
		return Ok(());
	}
	let which = if left.is_empty() {
		"of this restore".to_string()
	} else {
		left.join(", ")
	};
	let cause = cause.map(|error| format!(": {error}")).unwrap_or_default();
	Err(format!(
		"the account folders {which} could not be linked to their names{cause}; the files are restored, and starting the server finishes it"
	))
}
