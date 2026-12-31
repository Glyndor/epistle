//! A secret file of its own: no secret setting may name the file that holds a
//! storage key, or the configuration.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::config::{Config, sealed};

/// Refuse the first `(setting, file)` of `files` that is the configuration at
/// `path` or a key file of `config`, under any name: files are compared by
/// device and inode.
pub(super) fn refuse(
	config: &Config,
	path: &Path,
	files: &[(String, String)],
) -> Result<(), String> {
	let mut held = vec![("the configuration file", path)];
	if let Some(storage) = &config.storage {
		let server = storage.encryption_key_file.iter();
		held.extend(server.map(|key| ("the storage key", key.as_path())));
		let retired = storage.retired_key_files.iter();
		held.extend(retired.map(|key| ("a retired storage key", key.as_path())));
	}
	let tenants = config.tenants.iter();
	let tenants = tenants.filter_map(|tenant| tenant.encryption_key_file.as_deref());
	held.extend(tenants.map(|key| ("a tenant key", key)));

	for (name, file) in files {
		// A reference that does not resolve names no file.
		let Ok(file) = sealed::expanded(file) else {
			continue;
		};
		let Some(candidate) = identity(Path::new(&file)) else {
			continue;
		};
		if let Some((role, _)) = held
			.iter()
			.find(|(_, protected)| identity(protected) == Some(candidate))
		{
			return Err(format!(
				"{name} names {role}, so nothing is sealed or unsealed: give it a file of its own"
			));
		}
	}
	Ok(())
}

/// The device and inode behind `path`, following links.
fn identity(path: &Path) -> Option<(u64, u64)> {
	fs::metadata(path)
		.ok()
		.map(|metadata| (metadata.dev(), metadata.ino()))
}
