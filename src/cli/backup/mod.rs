//! The `epistle backup` and `epistle restore` subcommands.
//!
//! `create` builds the archive, `restore` lays one down again, and
//! `collect` decides what goes into one. The dump (and replay) of the
//! database lives in `db_dump` to keep each file under the per-file
//! 500-code-line cap; the test modules live in each owner's `tests/`
//! directory, with leaves by topic so each compile unit stays small.

mod action;
mod collect;
mod create;
mod db_dump;
pub(crate) mod fuzzing;
mod gunzip;
mod keys_note;
mod restore;
mod restore_files;
mod restore_links;
mod restore_listing;
mod restore_lock;
mod restore_signals;
mod restore_stage;
pub(in crate::cli) mod sealed;
mod tar_format;
mod verify;

// `restore_files` reads this through `super`.
use db_dump::DATABASE_SQL_NAME;

pub use action::BackupCli;
#[cfg(test)]
pub(super) use create::run;
pub(in crate::cli) use create::run_to;
#[cfg(test)]
#[allow(unused_imports)]
pub(super) use create::run_with;
#[allow(unused_imports)]
pub(in crate::cli) use restore::refuse_unsafe_targets;
#[cfg(test)]
pub(super) use restore::run_restore;
#[cfg(test)]
pub(in crate::cli) use restore::run_restore_reporting;
#[cfg(test)]
pub(super) use restore::run_restore_with;
pub(in crate::cli) use restore::{RestoreSummary, run_restore_from, run_restore_reporting_from};
pub(in crate::cli) use restore_signals::HeldSignals;
pub(in crate::cli) use sealed::{Identity, check_header, keygen};
pub(in crate::cli) use verify::verify;

// The test files reach all of this through `use super::*;`, as they did
// when the whole module was one file.
#[cfg(test)]
#[allow(unused_imports)]
use {
	crate::cli::term::live::{Steps, quiet},
	crate::config::{BlobBackendConfig, Config},
	collect::{collect_files, warn_externally_referenced},
	restore_files::{check_files, lay_files, load_failure_state},
	std::io::Write,
	std::os::unix::fs::PermissionsExt,
	std::path::{Path, PathBuf},
	std::process::ExitCode,
};

/// Build the gzip-compressed archive in memory; see [`tar_format`].
#[cfg(test)]
pub(in crate::cli) fn tar_gz(entries: &[(String, u32, Vec<u8>)]) -> std::io::Result<Vec<u8>> {
	tar_format::tar_gz(entries)
}

// The database dump/load code is split out into `db_dump` (the
// sibling module at the top of this file) so each compile unit
// stays under the per-file 500-line cap. Re-export the items the
// existing tests reach for so the test files' `use super::*;`
// glob keeps working unchanged.
#[allow(unused_imports)]
pub(crate) use db_dump::CapturedOutput;
#[allow(unused_imports)]
pub(super) use db_dump::collect_dump;
#[allow(unused_imports)]
pub(super) use db_dump::container_pg_dump_spec;
#[allow(unused_imports)]
pub(super) use db_dump::container_psql_load_spec;
#[allow(unused_imports)]
pub(super) use db_dump::host_pg_dump_spec;
#[allow(unused_imports)]
pub(super) use db_dump::host_psql_load_spec;
#[allow(unused_imports)]
pub(super) use db_dump::load_dump;
#[allow(unused_imports)]
pub(super) use db_dump::load_dump_container;
#[allow(unused_imports)]
pub(super) use db_dump::pg_dump_spec;
#[allow(unused_imports)]
pub(super) use db_dump::psql_load_spec;
#[allow(unused_imports)]
pub(super) use db_dump::run_command_capturing_stdout;
// Test-only re-exports: the existing test files use `use super::*;`
// to reach `BackupError`, `CommandSpec`, and `split_url_password`.
// `pub(crate)` is the widest visibility a child of a non-public
// module can give; the test files are grandchildren of `crate::cli`
// and the re-export must reach them.
#[cfg(test)]
#[allow(unused_imports)]
pub(crate) use db_dump::{BackupError, CommandSpec, split_url_password};

/// Parse the size an option takes: a byte count, or a count with a binary
/// suffix (K, M, G or T), as the other options take sizes. The count is never
/// zero.
pub(crate) fn parse_size(input: &str) -> Result<u64, String> {
	const INVALID: &str = "expected a byte count or a count with a binary suffix (K, M, G, T)";
	let trimmed = input.trim();
	let digit_end = trimmed
		.find(|character: char| !character.is_ascii_digit())
		.unwrap_or(trimmed.len());
	let (digits, suffix) = trimmed.split_at(digit_end);
	let multiplier: u64 = match suffix {
		"" => 1,
		"K" | "k" => 1 << 10,
		"M" | "m" => 1 << 20,
		"G" | "g" => 1 << 30,
		"T" | "t" => 1 << 40,
		_ => return Err(INVALID.to_string()),
	};
	digits
		.parse::<u64>()
		.ok()
		.and_then(|count| count.checked_mul(multiplier))
		.filter(|size| *size > 0)
		.ok_or_else(|| INVALID.to_string())
}

#[cfg(test)]
mod tests;
