//! Take the dump and replay it, choosing between the host tools and the `db`
//! service of the compose stack.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Stdio;

use crate::cli::backup::restore_signals::stop_if_arrived;
use crate::cli::backup::restore_stage::{Staged, scratch};
use crate::cli::init::compose_file_path;
use crate::config::Database;

use super::db_dump_container::{load_dump_container_replay_with, transaction};
use super::db_dump_marker::CLOSING_WINDOW;
use super::host::host_psql_replay_spec;
use super::spec::Stdin;
use super::{
	BackupError, CommandSpec, container_pg_dump_spec, container_psql_load_spec,
	default_program_resolver, ensure_stack_database, host_pg_dump_spec, host_psql_load_spec,
	output_ends_with_pg_dump_complete, run_command_capturing_stdout_with, run_command_with_stdout,
};

/// The free space the database dump asks for before it is taken, in bytes. The
/// size of the dump is not known until it is written, so this is a floor: a
/// dump that runs out of space part way fails on its exit status or on its
/// closing marker.
pub(crate) const DUMP_ROOM: u64 = 64 * 1024 * 1024;

/// Take the `pg_dump` into a file of its own beside the archive, and return
/// that file. The dump is never held in memory: its bytes go from the child
/// straight into the file, and the file is checked there. The file is created
/// with mode `0600` in the place a restore stages its archive
/// (`restore_stage::scratch`), and it is removed when the returned value is
/// dropped, so a dump that fails, or a stop signal that came during the dump,
/// leaves nothing behind. `room` is the free space the file's filesystem must
/// have before the dump starts; the dump is refused with
/// [`BackupError::NoRoom`] when it has less.
pub(crate) fn collect_dump_file_with(
	db: &Database,
	data_dir: &Path,
	resolver: &dyn Fn(&str) -> Option<PathBuf>,
	room: u64,
) -> Result<Staged, BackupError> {
	let spec = pg_dump_spec(db, data_dir)?;
	let (mut staged, file) = scratch(data_dir).map_err(dump_file_error)?;
	if let Some((free, _total)) = crate::smtp::diskspace::usage(&staged.path) {
		room_check(free, room, &staged.path)?;
	}
	let output = run_command_with_stdout(&spec, resolver, Stdio::from(file))?;
	if !output.status_ok {
		return Err(BackupError::CommandFailed {
			stderr: output.stderr.trim().to_string(),
			code: output.code,
		});
	}
	stop_if_arrived()?;
	staged.len = std::fs::metadata(&staged.path)
		.map_err(dump_file_error)?
		.len();
	if staged.len == 0 {
		return Err(BackupError::EmptyOutput);
	}
	if !file_ends_with_pg_dump_complete(&staged.path)? {
		return Err(BackupError::TruncatedDump);
	}
	Ok(staged)
}

/// Refuse a dump that needs `needed` bytes of room when `free` bytes are free on
/// the filesystem of `path`.
pub(super) fn room_check(free: u64, needed: u64, path: &Path) -> Result<(), BackupError> {
	if free < needed {
		return Err(BackupError::NoRoom {
			path: path.to_path_buf(),
			needed,
			free,
		});
	}
	Ok(())
}

/// The error a failure to create, write or read the dump file is reported as.
fn dump_file_error(error: std::io::Error) -> BackupError {
	BackupError::DumpFile(error.to_string())
}

/// Whether the dump in the file at `path` ends with pg_dump's closing marker.
/// Only the last [`CLOSING_WINDOW`] bytes of the file are read.
pub(crate) fn file_ends_with_pg_dump_complete(path: &Path) -> Result<bool, BackupError> {
	let mut file = File::open(path).map_err(dump_file_error)?;
	let len = file.metadata().map_err(dump_file_error)?.len();
	let window = len.min(CLOSING_WINDOW as u64);
	file.seek(SeekFrom::Start(len - window))
		.map_err(dump_file_error)?;
	let mut tail = Vec::new();
	file.read_to_end(&mut tail).map_err(dump_file_error)?;
	Ok(output_ends_with_pg_dump_complete(&tail))
}

/// Take the `pg_dump` and produce the bytes that go into the archive. The
/// caller has already decided the host vs container branch; the branch is
/// keyed on whether `compose_file_path(data_dir)` exists.
#[allow(dead_code)]
pub(crate) fn collect_dump(db: &Database, data_dir: &Path) -> Result<Vec<u8>, BackupError> {
	collect_dump_with(db, data_dir, &default_program_resolver)
}

/// Same as [`collect_dump`] with a custom program resolver. The resolver
/// decides what absolute path `argv[0]` resolves to, which is the only
/// way to swap the binary in a parallel-test environment without
/// racing other tests that share the process `PATH`.
///
/// The exit status is read before stdout is accepted. A dump tool that
/// printed the head of the SQL and then errored (a dropped connection, a
/// mid-stream error, any non-zero exit) did not produce a dump, so the
/// partial bytes are refused even when stdout is non-empty: a truncated
/// archive that lands in the backups directory and reads as good is worse
/// than no archive at all, because the operator only finds out at restore
/// time that the database is missing rows.
///
/// On a clean run the stdout is also checked for the closing marker
/// pg_dump writes at the end of a successful run
/// (`-- PostgreSQL database dump complete`). A capture that lost the tail
/// of the dump (a `podman exec` pipe closing on the operator's end, a
/// host filesystem out of space, a stub that `printf`'d some bytes and
/// exited zero) returns 0 and would pass the status gate otherwise; the
/// marker gate is what catches them.
pub(crate) fn collect_dump_with(
	db: &Database,
	data_dir: &Path,
	resolver: &dyn Fn(&str) -> Option<PathBuf>,
) -> Result<Vec<u8>, BackupError> {
	let spec = pg_dump_spec(db, data_dir)?;
	run_command_capturing_stdout_with(&spec, resolver).and_then(|output| {
		if !output.status_ok {
			return Err(BackupError::CommandFailed {
				stderr: output.stderr.trim().to_string(),
				code: output.code,
			});
		}
		if output.stdout.is_empty() {
			return Err(BackupError::EmptyOutput);
		}
		if !output_ends_with_pg_dump_complete(&output.stdout) {
			return Err(BackupError::TruncatedDump);
		}
		Ok(output.stdout)
	})
}

/// Run the SQL bytes from the archive into the configured database.
#[allow(dead_code)]
pub(crate) fn load_dump(db: &Database, data_dir: &Path, sql: &[u8]) -> Result<(), BackupError> {
	load_dump_with(db, data_dir, sql, &default_program_resolver)
}

/// Same as [`load_dump`] with a custom program resolver.
pub(crate) fn load_dump_with(
	db: &Database,
	data_dir: &Path,
	sql: &[u8],
	resolver: &dyn Fn(&str) -> Option<PathBuf>,
) -> Result<(), BackupError> {
	load_replay_with(db, data_dir, Stdin::Bytes(transaction(sql)), resolver)
}

/// Same as [`load_dump_with`] for the dump in the file at `path`. The file is
/// piped into the replay as it is read, so a restore never holds the dump whole.
pub(crate) fn load_dump_file_with(
	db: &Database,
	data_dir: &Path,
	path: &Path,
	resolver: &dyn Fn(&str) -> Option<PathBuf>,
) -> Result<(), BackupError> {
	load_replay_with(db, data_dir, Stdin::Dump(path.to_path_buf()), resolver)
}

/// Replay `input` into the configured database: through the `db` service when
/// the stack's compose file is there, through the host tools otherwise.
fn load_replay_with(
	db: &Database,
	data_dir: &Path,
	input: Stdin,
	resolver: &dyn Fn(&str) -> Option<PathBuf>,
) -> Result<(), BackupError> {
	if compose_file_path(data_dir).exists() {
		ensure_stack_database(db)?;
		load_dump_container_replay_with(&compose_file_path(data_dir), input, resolver)
	} else {
		let spec = host_psql_replay_spec(db, input)?;
		stop_if_arrived()?;
		run_command_capturing_stdout_with(&spec, resolver).and_then(|output| {
			if !output.status_ok {
				return Err(BackupError::CommandFailed {
					stderr: output.stderr.trim().to_string(),
					code: output.code,
				});
			}
			// As on the container path, a run that exits 0 without the COMMIT tag
			// did not commit: the stream was cut short and the server rolled back.
			if super::db_dump_container::confirmed_commit(&output.stdout) {
				Ok(())
			} else {
				Err(BackupError::NotCommitted)
			}
		})
	}
}

/// Build the command spec for taking the `pg_dump`. The host path shells
/// out to `pg_dump` directly; the container path runs `pg_dump` inside the
/// `db` service with `podup -f <compose> exec -T db`. The two paths share
/// the same invariant: the password never appears in argv, only in the
/// environment (`PGPASSWORD` on the host or loaded from the mounted
/// secret by `sh -c` inside the container). The image entrypoint uses
/// `POSTGRES_PASSWORD_FILE` at initialization; libpq does not read it.
pub(crate) fn pg_dump_spec(db: &Database, data_dir: &Path) -> Result<CommandSpec, BackupError> {
	let compose = compose_file_path(data_dir);
	if compose.exists() {
		ensure_stack_database(db)?;
		container_pg_dump_spec(&compose)
	} else {
		host_pg_dump_spec(db)
	}
}

/// Build the command spec for loading the SQL archive into the database.
/// Both paths run `psql` with the SQL on its standard input: the host path
/// directly, the container path through `podup exec -T db`.
#[allow(dead_code)]
pub(crate) fn psql_load_spec(
	db: &Database,
	data_dir: &Path,
	sql: &[u8],
) -> Result<CommandSpec, BackupError> {
	let compose = compose_file_path(data_dir);
	if compose.exists() {
		ensure_stack_database(db)?;
		container_psql_load_spec(&compose, sql)
	} else {
		host_psql_load_spec(db, sql)
	}
}
