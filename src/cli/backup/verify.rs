//! `epistle backup verify`: read an archive to its end and say whether it is
//! whole, without writing anything.

use std::ffi::OsStr;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::ExitCode;

use super::db_dump::{DATABASE_SQL_NAME, output_ends_with_pg_dump_complete};
use super::gunzip::{MAX_EXPANDED, Ratio, Shared};
use super::restore_files::{
	check_names, check_state_content, check_state_sizes, lays_down, relative_path,
};
use super::restore_listing::{MAX_MEMBERS, MAX_NAME_BYTES, hold_name, too_many_members};
use super::sealed::{Identity, Opened, open};
use super::tar_format::Reader;
use crate::util::path_component::StateFile;

/// What an archive that reads whole holds.
pub(in crate::cli::backup) struct Report {
	encrypted: bool,
	entries: usize,
	database: bool,
}

/// Run `backup verify` over `archive`.
pub(in crate::cli) fn verify(
	archive: impl Read,
	identity: Option<&Identity>,
	json: bool,
	out: &mut impl Write,
) -> ExitCode {
	let report = match check(archive, identity) {
		Ok(report) => report,
		Err(error) => {
			crate::cli::style::error(format_args!("verifying archive: {error}"));
			return ExitCode::FAILURE;
		}
	};
	if json {
		return crate::cli::json_out::print(
			out,
			&serde_json::json!({
				"encrypted": report.encrypted, "entries": report.entries,
				"database": report.database,
			}),
		);
	}
	let _ = writeln!(
		out,
		"the archive is whole: {} entries, {}, {}",
		report.entries,
		if report.database {
			"with a database dump"
		} else {
			"without a database dump"
		},
		if report.encrypted {
			"encrypted"
		} else {
			"not encrypted"
		}
	);
	ExitCode::SUCCESS
}

/// The bytes of a dump kept to look for its closing marker: more than the
/// check for it reads.
const TAIL_LEN: usize = 4096;

/// Keeps the last [`TAIL_LEN`] bytes of what is written to it.
#[derive(Default)]
struct Tail(Vec<u8>);

impl Write for Tail {
	fn write(&mut self, data: &[u8]) -> io::Result<usize> {
		self.0.extend_from_slice(data);
		self.0.drain(..self.0.len().saturating_sub(TAIL_LEN));
		Ok(data.len())
	}

	fn flush(&mut self) -> io::Result<()> {
		Ok(())
	}
}

/// Read every member, then the rest of both streams, so the checksum of the
/// compression and every sealed chunk are checked too.
fn check(archive: impl Read, identity: Option<&Identity>) -> io::Result<Report> {
	check_with_cap(archive, identity, MAX_EXPANDED, MAX_MEMBERS, MAX_NAME_BYTES)
}

/// [`check`] with the expansion and member caps given. Restore reads the same
/// archive under the same ones, and the same checks on the archive itself, so
/// verify reaches the verdict restore would. The name and size of every member
/// are held for those checks: the member cap bounds the entries (128 MiB when
/// it is reached) and `max_name_bytes` the names.
pub(in crate::cli::backup) fn check_with_cap(
	archive: impl Read,
	identity: Option<&Identity>,
	cap: u64,
	max_members: usize,
	max_name_bytes: usize,
) -> io::Result<Report> {
	let source = Shared::new(archive);
	let ahead = source.0.clone();
	let opened = open(source, identity)?;
	let encrypted = matches!(opened, Opened::Sealed(_));
	let mut entries = 0;
	let mut database = false;
	let mut members: Vec<(String, u64)> = Vec::new();
	let mut name_bytes = 0;
	// Nothing is written and of the dump only its end is held, so memory does
	// not grow with what the archive expands to. The decoder reads through a
	// buffer, so what it reads past the gzip member is still there to be seen.
	let gzip = flate2::bufread::GzDecoder::new(BufReader::new(opened));
	let held = Ratio::new(gzip, ahead, cap);
	let ratio = held.on.clone();
	let mut reader = Reader::new(held, cap).bounded(cap);
	while let Some(member) = reader.next_member()? {
		// The record of the size comes before the first member.
		if reader.records_size() {
			ratio.set(false);
		}
		if entries >= max_members {
			return Err(too_many_members(max_members));
		}
		entries += 1;
		hold_name(&mut name_bytes, &member.name, max_name_bytes)?;
		members.push((member.name.clone(), member.size));
		let state = Path::new(&member.name).file_name();
		if state == Some(OsStr::new(StateFile::UidNext.name())) {
			// Sized first, so no more than a number is ever held.
			check_state_sizes(&[(&member.name, member.size)])?;
			let mut content = Vec::new();
			io::copy(&mut reader, &mut content)?;
			check_state_content(&content)?;
		}
		// As a restore does: the first dump is the one, and a member it does
		// not lay down has no destination to be judged.
		if member.name == DATABASE_SQL_NAME && !database {
			let mut tail = Tail::default();
			io::copy(&mut reader, &mut tail)?;
			if !output_ends_with_pg_dump_complete(&tail.0) {
				return Err(io::Error::other(
					"database.sql does not end with the pg_dump closing marker, so it is incomplete",
				));
			}
			database = true;
		} else if lays_down(&member.name) {
			relative_path(&member.name)?;
		}
	}
	reader.drain()?;
	// Nothing may follow the gzip member: a second member, or any other data,
	// is not part of this archive.
	let mut source = reader.into_source();
	if !source.inner.get_mut().fill_buf()?.is_empty() {
		return Err(io::Error::other(
			"data follows the end of the archive, so it is not a backup made by epistle",
		));
	}
	if entries == 0 {
		return Err(io::Error::other("archive is empty"));
	}
	let names: Vec<&str> = members.iter().map(|(name, _)| name.as_str()).collect();
	check_names(&names)?;
	let sized: Vec<(&str, u64)> = members
		.iter()
		.map(|(name, size)| (name.as_str(), *size))
		.collect();
	check_state_sizes(&sized)?;
	Ok(Report {
		encrypted,
		entries,
		database,
	})
}
