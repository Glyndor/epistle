//! The registry files in the held form while the account folders are under
//! `accounts/by-id`. An older release refuses that form, so it starts without
//! giving identifiers away; this release reads both forms.
//!
//! The registry is written before the first folder moves and again, in the
//! old form, after the last one is back. Each file is written under the lock
//! its own writers take: `accounts.toml` for the registry, the file itself for
//! the external registry. Nothing is taken while a folder is renamed.

use std::fs;
use std::io::{self, ErrorKind};
use std::path::Path;
use std::time::Duration;

use super::super::registry::{self, Form, Registry};
use crate::storage::lock::FileLock;
use crate::storage::locked::lock_path;

/// Before a folder moves: the held form, when this pass moves folders or the
/// folders are moved already (a registry an older build left in the old form
/// is converted at the next start).
pub(super) fn hold_before_move(data_dir: &Path, moving: bool, wait: Duration) -> io::Result<()> {
	let moved = registry::form_for(&registry::path(data_dir))? == Form::Held;
	if moving || moved {
		write(data_dir, Form::Held, wait)?;
	}
	Ok(())
}

/// After every folder is back under its name: the old form, the last write.
pub(super) fn release(data_dir: &Path, wait: Duration) -> io::Result<()> {
	write(data_dir, Form::Old, wait)
}

/// When a pass moved no folder: the form that the container allows, which is
/// the old form while its mark is absent.
pub(super) fn settle(data_dir: &Path, wait: Duration) -> io::Result<()> {
	let form = registry::form_for(&registry::path(data_dir))?;
	write(data_dir, form, wait)
}

/// Write each registry file that exists in `form`, each under its own lock.
/// An error stops the write: a file that cannot be written must stop the moves.
fn write(data_dir: &Path, form: Form, wait: Duration) -> io::Result<()> {
	let accounts = lock_path(&data_dir.join(crate::directory_store::DYNAMIC_FILE));
	rewrite(&registry::path(data_dir), form, &accounts, wait)?;
	let external = registry::external_path(data_dir);
	rewrite(&external, form, &lock_path(&external), wait)
}

/// Load the file at `path` under `lock` and write it back in `form`. A file
/// that is not there stays absent: the held form never creates one.
fn rewrite(path: &Path, form: Form, lock: &Path, wait: Duration) -> io::Result<()> {
	// A file that is not there needs no lock, so none is left behind.
	if !exists(path)? {
		return Ok(());
	}
	let _held = FileLock::acquire_within(lock, wait)?;
	// Read again under the lock: the file may have gone meanwhile, and then
	// nothing is written.
	match Registry::read(path)? {
		Some(registry) => registry.save_as(path, form),
		None => Ok(()),
	}
}

fn exists(path: &Path) -> io::Result<bool> {
	match fs::symlink_metadata(path) {
		Ok(_) => Ok(true),
		Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
		Err(error) => Err(error),
	}
}

#[cfg(test)]
mod held_tests;
