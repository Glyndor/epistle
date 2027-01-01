//! `[backup]`: how the archives of `epistle backup` are encrypted.

use std::path::PathBuf;

use serde::Deserialize;

/// The `[backup]` table.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Backup {
	/// The recipient file `epistle backup keygen` writes (`<identity>.pub`).
	/// When set, every archive is encrypted for it, and a backup fails when
	/// the file cannot be read. `--encrypt-to` overrides it for one run.
	/// Unset by default.
	pub encrypt_to: Option<PathBuf>,
}

impl Backup {
	/// A recipient that names no file is refused.
	pub(crate) fn validate(&self) -> Result<(), String> {
		match &self.encrypt_to {
			Some(path) if path.as_os_str().is_empty() => {
				Err("[backup] encrypt_to must name a file".into())
			}
			_ => Ok(()),
		}
	}
}

#[cfg(test)]
mod tests;
