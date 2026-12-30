//! The record of a `db upgrade` that has begun moving the database and has
//! not yet passed its row counts or been put back. It is kept as
//! `db-upgrade.json` in data_dir and names the two majors, the dump taken
//! before the move and the compose file as it was before it, so a run that
//! was cut short (a dropped SSH session, a reboot, an OOM kill) can put the
//! old major back before the next run starts over. While it is there,
//! `epistle serve`, `stack up` and `stack update` refuse to run: after a
//! reboot the units start the mail service without passing through `stack up`.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// The file under data_dir that holds the record.
const FILE: &str = "db-upgrade.json";

/// The format of the record this release writes and reads.
pub(crate) const VERSION: u32 = 1;

/// What a move records before it stops mail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Marker {
	/// The format of the record, [`VERSION`].
	pub(crate) version: u32,
	/// The PostgreSQL major the move starts from.
	pub(crate) from: u32,
	/// The PostgreSQL major the move goes to.
	pub(crate) to: u32,
	/// The dump taken before the move, once it is taken.
	pub(crate) dump: Option<PathBuf>,
	/// The compose file as it was before the move; a rollback writes it back.
	pub(crate) compose: String,
}

/// The path of the record under `data_dir`.
pub(in crate::cli) fn location(data_dir: &Path) -> PathBuf {
	data_dir.join(FILE)
}

/// Whether a record is there. One that cannot be read counts as there, so a
/// stack whose state cannot be told apart from a cut move is not started.
pub(in crate::cli) fn present(data_dir: &Path) -> bool {
	location(data_dir).try_exists().unwrap_or(true)
}

/// Read the record. `Ok(None)` when there is none; `Err` when the file is
/// there but cannot be read or is not a record of [`VERSION`].
pub(in crate::cli) fn read(data_dir: &Path) -> Result<Option<Marker>, String> {
	let file = location(data_dir);
	let bytes = match std::fs::read(&file) {
		Ok(bytes) => bytes,
		Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
		Err(error) => return Err(format!("cannot read {}: {error}", file.display())),
	};
	let record: Marker = serde_json::from_slice(&bytes).map_err(|error| {
		crate::storage::unparsable::unparsable(
			&file.display().to_string(),
			crate::storage::unparsable::json_place(&error),
		)
	})?;
	if record.version != VERSION {
		return Err(format!(
			"{} is a database upgrade record of version {}; this release reads version {VERSION}",
			file.display(),
			record.version
		));
	}
	Ok(Some(record))
}

/// Write the record atomically, owner-only, replacing the one before it.
pub(in crate::cli) fn write(data_dir: &Path, record: &Marker) -> std::io::Result<()> {
	let bytes = serde_json::to_vec_pretty(record).map_err(std::io::Error::other)?;
	crate::storage::write_secret(&location(data_dir), &bytes)
}

/// Remove the record. A record that is already gone is not an error.
pub(in crate::cli) fn remove(data_dir: &Path) -> std::io::Result<()> {
	match std::fs::remove_file(location(data_dir)) {
		Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
		_ => Ok(()),
	}
}
