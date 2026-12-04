//! Giving the records of the delivery log that predate the account identifier
//! the one their account holds now.
//!
//! Only the files of days before today are rewritten: the record of a day
//! that is over is not appended to any more, so replacing the file cannot lose
//! a line that a writer is adding. A line that already holds an identifier, a
//! line that names no account, one that is not JSON and one whose account has
//! no identifier are copied as they are; only a line that is filled is
//! written again, with its keys in the order the JSON writer gives them.

use std::fs;
use std::path::Path;

use super::{DeliveryLog, date_for_epoch, parse_day_filename};
use crate::directory_store::AccountId;

/// The largest file read whole to be filled. A bigger one is left as it is.
const MAX_FILE_BYTES: u64 = 128 * 1024 * 1024;

impl DeliveryLog {
	/// Write into every line of the files of earlier days that names an
	/// account and holds no `account_id` the identifier `id_of` gives for that
	/// account, and say how many lines got one. A file is replaced, atomically,
	/// only when one of its lines changes. `now_epoch` says which day is today.
	pub fn fill_account_ids(
		&self,
		id_of: impl Fn(&str) -> Option<AccountId>,
		now_epoch: u64,
	) -> std::io::Result<usize> {
		if !self.root.is_dir() {
			return Ok(0);
		}
		let today = date_for_epoch(now_epoch);
		let mut filled = 0;
		for entry in fs::read_dir(&self.root)? {
			let entry = entry?;
			let Ok(name) = entry.file_name().into_string() else {
				continue;
			};
			match parse_day_filename(&name) {
				Some(day) if day < today => filled += fill_file(&entry.path(), &id_of)?,
				_ => {}
			}
		}
		Ok(filled)
	}
}

/// Fill the lines of the log file `path`, and say how many changed.
fn fill_file(path: &Path, id_of: &impl Fn(&str) -> Option<AccountId>) -> std::io::Result<usize> {
	let meta = fs::symlink_metadata(path)?;
	if !meta.is_file() {
		return Ok(0);
	}
	if meta.len() > MAX_FILE_BYTES {
		tracing::warn!(
			"a delivery log file is too large to fill with account identifiers; it is left as it is"
		);
		return Ok(0);
	}
	let bytes = fs::read(path)?;
	let mut out = Vec::with_capacity(bytes.len());
	let mut filled = 0;
	for line in bytes.split_inclusive(|byte| *byte == b'\n') {
		let body = line.strip_suffix(b"\n").unwrap_or(line);
		match stamped(body, id_of) {
			Some(changed) => {
				out.extend_from_slice(&changed);
				if body.len() != line.len() {
					out.push(b'\n');
				}
				filled += 1;
			}
			None => out.extend_from_slice(line),
		}
	}
	if filled > 0 {
		crate::storage::write_secret(path, &out)?;
	}
	Ok(filled)
}

/// The line `body` with the identifier of its account added, or `None` when
/// it needs none: it is not a JSON object, names no account, already holds an
/// identifier, or its account has none.
fn stamped(body: &[u8], id_of: &impl Fn(&str) -> Option<AccountId>) -> Option<Vec<u8>> {
	let mut record: serde_json::Map<String, serde_json::Value> =
		serde_json::from_slice(body).ok()?;
	let account = record.get("account")?.as_str()?;
	let held = record
		.get("account_id")
		.and_then(serde_json::Value::as_str)
		.is_some_and(|text| text.parse::<AccountId>().is_ok());
	if held {
		return None;
	}
	let id = id_of(account)?;
	record.insert(
		"account_id".to_string(),
		serde_json::Value::String(id.to_string()),
	);
	serde_json::to_vec(&record).ok()
}
