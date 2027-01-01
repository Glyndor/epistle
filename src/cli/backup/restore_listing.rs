//! Reads the listing of a backup archive: its members, the name each account
//! folder records, and the copy of `database.sql` kept for the restore.

use std::io::BufRead;
use std::path::Path;

use super::db_dump::DATABASE_SQL_NAME;
use super::restore_stage::{self, Staged};
use super::tar_format::Reader;
use crate::util::path_component::{NAME_RECORD, read_name_record};

/// One member of the archive as the check of it saw it.
pub(super) struct Listed {
	pub(super) name: String,
	pub(super) size: u64,
	/// What the member records, when it records the name of a folder.
	pub(super) record: Option<String>,
}

/// The most members an archive may hold. The name of each one is kept until
/// the restore ends, so a longer archive is refused while it is read.
pub(super) const MAX_MEMBERS: usize = 1 << 22;

/// Why an archive with more than `max_members` members is refused.
pub(super) fn too_many_members(max_members: usize) -> std::io::Error {
	std::io::Error::other(format!(
		"the archive holds more than {max_members} members; nothing was restored"
	))
}

/// The most bytes the member names of an archive may add up to: under the
/// member cap alone, long names could still take hundreds of GiB.
pub(super) const MAX_NAME_BYTES: usize = 256 << 20;

/// Count `name` into the bytes of the names `held`, refused past `cap`.
pub(super) fn hold_name(held: &mut usize, name: &str, cap: usize) -> std::io::Result<()> {
	*held = held.saturating_add(name.len());
	if *held > cap {
		return Err(std::io::Error::other(format!(
			"the names of the archive's members add up to more than {cap} bytes; nothing was restored"
		)));
	}
	Ok(())
}

/// The members of the archive, in order, and the content of `database.sql`.
pub(super) struct Listing {
	pub(super) members: Vec<Listed>,
	/// The dump, as a file of its own, when it was kept.
	pub(super) database_sql: Option<Staged>,
}

/// Read every member of the staged archive, and then the rest of the stream, so
/// the gzip trailer is read and its checksum and length are compared before
/// anything is written. The database dump is copied to a file of its own when
/// `keep_sql` is set, and is never held in memory; every other member is read
/// and dropped.
pub(super) fn inspect<R: BufRead>(
	mut reader: Reader<flate2::bufread::GzDecoder<R>>,
	data_dir: &Path,
	keep_sql: bool,
	max_members: usize,
	max_name_bytes: usize,
) -> std::io::Result<Listing> {
	let mut members = Vec::new();
	let mut name_bytes = 0;
	let mut database_sql = None;
	while let Some(member) = reader.next_member()? {
		if members.len() >= max_members {
			return Err(too_many_members(max_members));
		}
		hold_name(&mut name_bytes, &member.name, max_name_bytes)?;
		let mut record = None;
		if member.name == DATABASE_SQL_NAME && database_sql.is_none() && keep_sql {
			let (mut sql, mut file) = restore_stage::scratch_in_staging(data_dir)?;
			sql.len = std::io::copy(&mut reader, &mut file)?;
			database_sql = Some(sql);
		} else {
			if Path::new(&member.name).file_name() == Some(NAME_RECORD.as_ref()) {
				record = read_name_record(&mut reader);
			}
			// The body is read and dropped: the whole archive has to be read
			// for its checksum to be checked against what it records.
			std::io::copy(&mut reader, &mut std::io::sink())?;
		}
		members.push(Listed {
			name: member.name,
			size: member.size,
			record,
		});
	}
	reader.drain()?;
	// Nothing may follow the gzip member: a second member, or any other data,
	// is not part of this archive.
	let mut source = reader.into_source();
	if !source.get_mut().fill_buf()?.is_empty() {
		return Err(std::io::Error::other(
			"data follows the end of the archive, so it is not a backup made by epistle; nothing was restored",
		));
	}
	Ok(Listing {
		members,
		database_sql,
	})
}

/// Whether the archive entry `name` lies in the folder of an account under the
/// account's name.
pub(super) fn names_account_folder(name: &str) -> bool {
	name.strip_prefix("data/accounts/")
		.is_some_and(|rest| !rest.starts_with("by-id/"))
}
