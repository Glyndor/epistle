//! Who may own and write a key file. The checks are made on what was opened,
//! so a link is followed and the file it leads to is the one judged.

use std::fs::Metadata;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// An identity is private: only its owner may reach it.
pub(super) fn identity(path: &Path, file: &Metadata) -> Result<(), String> {
	let mode = file.mode();
	if mode & 0o077 != 0 {
		return Err(format!(
			"{} is readable or writable by group or others (mode {:o}); run chmod 600 on it",
			path.display(),
			mode & 0o777
		));
	}
	owner(path, file)
}

/// A recipient is public, but whoever can change it chooses who can read the
/// next archive.
pub(super) fn recipient(path: &Path, file: &Metadata) -> Result<(), String> {
	let mode = file.mode();
	if mode & 0o022 != 0 {
		return Err(format!(
			"{} is writable by group or others (mode {:o}); run chmod go-w on it",
			path.display(),
			mode & 0o777
		));
	}
	owner(path, file)?;
	let resolved = std::fs::canonicalize(path)
		.map_err(|error| format!("reading {}: {error}", path.display()))?;
	let Some(directory) = resolved.parent() else {
		return Ok(());
	};
	let mode = std::fs::metadata(directory)
		.map_err(|error| format!("reading {}: {error}", directory.display()))?
		.mode();
	if mode & 0o022 != 0 && mode & 0o1000 == 0 {
		return Err(format!(
			"{} is in a directory group or others can write, so it can be replaced; run chmod go-w {}",
			path.display(),
			directory.display()
		));
	}
	Ok(())
}

/// Root and the account running the command are the only owners trusted.
fn owner(path: &Path, file: &Metadata) -> Result<(), String> {
	// SAFETY: geteuid takes no argument, touches no memory and cannot fail.
	let own = unsafe { libc::geteuid() };
	if file.uid() == 0 || file.uid() == own {
		return Ok(());
	}
	Err(format!(
		"{} is owned by account {}, neither root nor the one running this command; run chown {own} on it",
		path.display(),
		file.uid()
	))
}
