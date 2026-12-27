//! Tests for the dump that is written to a file beside the archive, instead of
//! being held in memory. The file is private to the backup, its end is checked
//! on disk, it is removed when the backup stops, and the archive reads it in
//! pieces.

use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use super::dispatch::room_check;
use super::{BackupError, DUMP_ROOM, collect_dump_file_with};
use crate::cli::backup::collect::Plan;
use crate::cli::backup::create::write_archive;
use crate::cli::backup::restore_stage::STAGING_DIR;
use crate::cli::backup::tests::helpers::retry_on_text_file_busy;
use crate::config::Database;

/// The closing marker and the tail of a complete dump.
const COMPLETE_TAIL: &str = "-- full schema\n-- PostgreSQL database dump complete\n";

/// The most bytes one read through the archive writer may take. The writer
/// copies in pieces of a few kilobytes; a whole-dump read would be far larger.
const READ_LIMIT: usize = 64 * 1024;

/// A reader that counts the reads made through it and the largest of them.
struct Counting<R> {
	inner: R,
	largest: usize,
	total: u64,
}

impl<R: Read> Read for Counting<R> {
	fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
		let read = self.inner.read(buf)?;
		self.largest = self.largest.max(read);
		self.total += read as u64;
		Ok(read)
	}
}

/// Write an executable `/bin/sh` stub at `dest` that runs `script`.
fn write_script(dest: &Path, script: &str) {
	fs::write(dest, format!("#!/bin/sh\n{script}\n")).expect("write stub");
	let mut perms = fs::metadata(dest).expect("stub stat").permissions();
	perms.set_mode(0o700);
	fs::set_permissions(dest, perms).expect("stub chmod");
}

/// A `Database` with a URL and no password file, so the host branch builds a
/// plain `pg_dump` invocation.
fn database() -> Database {
	toml::from_str(r#"url = "postgres://epistle@%2Frun%2Fpostgresql/epistle""#).expect("database")
}

/// A tempdir with a data directory in it. The dump file goes beside the data
/// directory, so into the tempdir.
fn layout() -> (tempfile::TempDir, PathBuf) {
	let root = tempfile::tempdir().expect("root");
	let data_dir = root.path().join("data");
	fs::create_dir(&data_dir).expect("data dir");
	(root, data_dir)
}

/// Whether nothing a dump or a restore wrote is left in `root` or in the
/// staging folder of its data directory.
fn no_scratch_files(root: &Path) -> bool {
	let beside = fs::read_dir(root).expect("root").flatten().all(|entry| {
		!entry
			.file_name()
			.to_string_lossy()
			.starts_with(".epistle-restore-")
	});
	beside && !root.join("data").join(STAGING_DIR).exists()
}

/// Take the dump with a `pg_dump` stub that runs `script`.
fn dump_with_script(
	root: &Path,
	data_dir: &Path,
	script: &str,
) -> Result<crate::cli::backup::restore_stage::Staged, BackupError> {
	let stubs = tempfile::tempdir_in(root).expect("stubs");
	let stub = stubs.path().join("pg_dump");
	write_script(&stub, script);
	let resolver = |candidate: &str| (candidate == "pg_dump").then(|| stub.clone());
	retry_on_text_file_busy(|| collect_dump_file_with(&database(), data_dir, &resolver, DUMP_ROOM))
}

/// A complete dump is written to a file of mode `0600` beside the data
/// directory, its bytes are the bytes the tool printed, and the file is
/// removed when it is dropped.
#[test]
fn dump_is_written_to_a_private_file_beside_data_dir() {
	let (root, data_dir) = layout();
	let script = format!("printf '%b' '{}'", COMPLETE_TAIL.replace('\n', "\\n"));
	let staged = dump_with_script(root.path(), &data_dir, &script).expect("dump");
	assert_eq!(staged.len, COMPLETE_TAIL.len() as u64);
	assert!(staged.path.starts_with(root.path()), "{:?}", staged.path);
	let mode = fs::metadata(&staged.path)
		.expect("stat")
		.permissions()
		.mode()
		& 0o777;
	assert_eq!(mode, 0o600, "the dump file is private to the user");
	assert_eq!(
		fs::read(&staged.path).expect("read"),
		COMPLETE_TAIL.as_bytes()
	);
	let path = staged.path.clone();
	drop(staged);
	assert!(
		!path.exists(),
		"the dump file is removed when it is dropped"
	);
}

/// A dump that ends before pg_dump's closing marker is refused on its file,
/// and nothing is left beside the data directory.
#[test]
fn dump_that_ends_early_leaves_no_file_behind() {
	let (root, data_dir) = layout();
	let result = dump_with_script(root.path(), &data_dir, "echo '-- partial schema'");
	assert!(
		matches!(result, Err(BackupError::TruncatedDump)),
		"a dump without the closing marker is refused as TruncatedDump"
	);
	assert!(no_scratch_files(root.path()), "the dump file is removed");
}

/// A dump tool that exits with a failure is refused, and the partial file it
/// wrote is removed with the error.
#[test]
fn failed_dump_leaves_no_file_behind() {
	let (root, data_dir) = layout();
	let result = dump_with_script(root.path(), &data_dir, "echo '-- partial schema'; exit 23");
	match result {
		Err(BackupError::CommandFailed { code, .. }) => assert_eq!(code, Some(23)),
		_ => panic!("a failed dump must be refused with its exit status"),
	}
	assert!(no_scratch_files(root.path()), "the dump file is removed");
}

/// A dump that asks for more room than the filesystem has is refused before
/// the tool runs, with the room it needs named in the error.
#[test]
fn dump_without_room_is_refused_before_the_tool_runs() {
	let (root, data_dir) = layout();
	let sentinel = root.path().join("ran");
	let script = format!(
		"touch '{}'; echo '-- PostgreSQL database dump complete'",
		sentinel.display()
	);
	let stubs = tempfile::tempdir_in(root.path()).expect("stubs");
	let stub = stubs.path().join("pg_dump");
	write_script(&stub, &script);
	let resolver = |candidate: &str| (candidate == "pg_dump").then(|| stub.clone());
	let result = retry_on_text_file_busy(|| {
		collect_dump_file_with(&database(), &data_dir, &resolver, u64::MAX)
	});
	match result {
		Err(BackupError::NoRoom { needed, .. }) => assert_eq!(needed, u64::MAX),
		_ => panic!("a dump without room must be refused as NoRoom"),
	}
	assert!(
		!sentinel.exists(),
		"the dump tool must not run without room"
	);
	assert!(no_scratch_files(root.path()), "the dump file is removed");
}

/// A dump larger than the reads the archive makes is copied into the archive
/// in pieces: every read through the writer is at most [`READ_LIMIT`] bytes,
/// and all the bytes of the file are read.
#[test]
fn archive_reads_a_dump_larger_than_one_read_in_pieces() {
	let (root, data_dir) = layout();
	let script = "head -c 1048576 /dev/zero | tr '\\0' 'a'; echo; echo '-- PostgreSQL database dump complete'";
	let staged = dump_with_script(root.path(), &data_dir, script).expect("dump");
	assert!(
		staged.len > 1024 * 1024,
		"the dump is larger than a megabyte"
	);
	let mut counting = Counting {
		inner: File::open(&staged.path).expect("open the dump"),
		largest: 0,
		total: 0,
	};
	let plan = Plan {
		root: root.path().to_path_buf(),
		files: Vec::new(),
		vanished: 0,
	};
	let mut out = Vec::new();
	let source: &mut dyn Read = &mut counting;
	write_archive(&mut out, &plan, Some((source, staged.len)), 0).expect("archive");
	assert_eq!(
		counting.total, staged.len,
		"every byte of the dump is archived"
	);
	assert!(
		counting.largest <= READ_LIMIT,
		"no single read may take the whole dump: the largest read was {} bytes",
		counting.largest
	);
}

/// The room decision compares with the free bytes and never reads the disk: the
/// dump runs with exactly the room it asks for and is refused one byte past it.
#[test]
fn the_room_check_refuses_only_below_the_room_asked_for() {
	let path = Path::new("dump");
	let cases = [
		(100, 100, true),
		(101, 100, true),
		(99, 100, false),
		(0, 1, false),
	];
	for (free, needed, fits) in cases {
		let result = room_check(free, needed, path);
		assert_eq!(result.is_ok(), fits, "free {free}, needed {needed}");
		if !fits {
			match result {
				Err(BackupError::NoRoom {
					needed: named,
					free: seen,
					..
				}) => assert_eq!((named, seen), (needed, free)),
				_ => panic!("free {free}, needed {needed}: not refused as NoRoom"),
			}
		}
	}
}
