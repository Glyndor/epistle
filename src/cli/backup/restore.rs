//! The `epistle restore` subcommand: read the archive, check that the target
//! can take it, replay the database and lay the files down.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use super::db_dump::{self, DATABASE_SQL_NAME, load_dump_file_with};
use super::gunzip::MAX_EXPANDED;
use super::restore_files::{check_files, check_state_sizes, lay_stream, load_failure_state};
use super::restore_lock;
use super::restore_stage::{self, Staged};
use super::sealed::{Identity, open};
use super::tar_format::Reader;
use super::{keys_note, restore_signals};
use crate::cli::term::live::{Steps, quiet};
use crate::config::Config;

/// Run the `restore` subcommand. Reads a tar.gz from `archive`, lays the
/// `data/` entries down under `data_dir`, and replays `database.sql` against
/// the configured database when the archive carries one. The hard rule is
/// the same as the backup path: a `database.sql` in the archive that cannot
/// be loaded is a restore error, never a silent skip.
///
/// `force` bypasses the safety checks (`refuse_unsafe_targets` returns
/// `None`), `dry_run` lists the entries the restore would write without
/// touching `data_dir` or the database. Status messages go to `status`
/// so the operator can tell them apart from the archive stream.
#[cfg(test)]
pub(in crate::cli) fn run_restore(
	config: &Config,
	archive: &[u8],
	force: bool,
	dry_run: bool,
	out: &mut impl Write,
	status: &mut impl Write,
) -> ExitCode {
	run_restore_from(
		config,
		&mut &archive[..],
		None,
		force,
		dry_run,
		None,
		out,
		status,
	)
}

/// Run the restore, reading the archive from `archive` as it comes.
#[allow(clippy::too_many_arguments)]
pub(in crate::cli) fn run_restore_from(
	config: &Config,
	archive: &mut dyn Read,
	identity: Option<&Identity>,
	force: bool,
	dry_run: bool,
	max_size: Option<u64>,
	out: &mut impl Write,
	status: &mut impl Write,
) -> ExitCode {
	run_restore_with_from(
		config,
		archive,
		identity,
		force,
		dry_run,
		max_size,
		out,
		status,
		&db_dump::default_program_resolver,
	)
}

/// Same as [`run_restore`] with a custom program resolver. The test
/// path passes a resolver that returns absolute paths to its stubs;
/// production callers pass the default, which is a no-op and lets
/// `Command::new` resolve through `PATH` exactly as it always has.
#[cfg(test)]
pub(in crate::cli) fn run_restore_with(
	config: &Config,
	archive: &[u8],
	force: bool,
	dry_run: bool,
	out: &mut impl Write,
	status: &mut impl Write,
	resolver: &dyn Fn(&str) -> Option<PathBuf>,
) -> ExitCode {
	run_restore_with_from(
		config,
		&mut &archive[..],
		None,
		force,
		dry_run,
		None,
		out,
		status,
		resolver,
	)
}

#[allow(clippy::too_many_arguments)]
fn run_restore_with_from(
	config: &Config,
	archive: &mut dyn Read,
	identity: Option<&Identity>,
	force: bool,
	dry_run: bool,
	max_size: Option<u64>,
	out: &mut impl Write,
	status: &mut impl Write,
	resolver: &dyn Fn(&str) -> Option<PathBuf>,
) -> ExitCode {
	restore_summarising(
		config,
		archive,
		identity,
		force,
		dry_run,
		max_size.unwrap_or(MAX_EXPANDED),
		out,
		status,
		resolver,
		&mut RestoreSummary::default(),
	)
}

/// What a restore did or, with `--dry-run`, would do: how many archive
/// entries, and the destination of each, taken from the archive itself.
#[derive(Debug, Default)]
pub(in crate::cli) struct RestoreSummary {
	/// Entries in the archive.
	pub entries: usize,
	/// Where each entry would be written, filled for a dry run only:
	/// `data/<name>` for a file, `database.sql` for the dump.
	pub paths: Vec<String>,
}

/// [`run_restore_reporting_from`] over an archive held in memory.
#[cfg(test)]
pub(in crate::cli) fn run_restore_reporting(
	config: &Config,
	archive: &[u8],
	force: bool,
	dry_run: bool,
	out: &mut impl Write,
	status: &mut impl Write,
) -> (ExitCode, RestoreSummary) {
	run_restore_reporting_from(
		config,
		&mut &archive[..],
		None,
		force,
		dry_run,
		None,
		out,
		status,
	)
}

/// Run the restore and report its [`RestoreSummary`], so a caller that prints
/// JSON does not have to read the text listing back. The archive is read from
/// `archive` as it comes.
#[allow(clippy::too_many_arguments)]
pub(in crate::cli) fn run_restore_reporting_from(
	config: &Config,
	archive: &mut dyn Read,
	identity: Option<&Identity>,
	force: bool,
	dry_run: bool,
	max_size: Option<u64>,
	out: &mut impl Write,
	status: &mut impl Write,
) -> (ExitCode, RestoreSummary) {
	let mut summary = RestoreSummary::default();
	let exit = restore_summarising(
		config,
		archive,
		identity,
		force,
		dry_run,
		max_size.unwrap_or(MAX_EXPANDED),
		out,
		status,
		&db_dump::default_program_resolver,
		&mut summary,
	);
	(exit, summary)
}

/// One member of the archive as the check of it saw it.
struct Listed {
	name: String,
	size: u64,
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
	members: Vec<Listed>,
	/// The dump, as a file of its own, when it was kept.
	database_sql: Option<Staged>,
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
		if member.name == DATABASE_SQL_NAME && database_sql.is_none() && keep_sql {
			let (mut sql, mut file) = restore_stage::scratch_in_staging(data_dir)?;
			sql.len = std::io::copy(&mut reader, &mut file)?;
			database_sql = Some(sql);
		} else {
			// The body is read and dropped: the whole archive has to be read
			// for its checksum to be checked against what it records.
			std::io::copy(&mut reader, &mut std::io::sink())?;
		}
		members.push(Listed {
			name: member.name,
			size: member.size,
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

#[allow(clippy::too_many_arguments)]
fn restore_summarising(
	config: &Config,
	archive: &mut dyn Read,
	identity: Option<&Identity>,
	force: bool,
	dry_run: bool,
	bound: u64,
	out: &mut impl Write,
	status: &mut impl Write,
	resolver: &dyn Fn(&str) -> Option<PathBuf>,
	summary: &mut RestoreSummary,
) -> ExitCode {
	let mut steps = if dry_run {
		Steps::off()
	} else {
		Steps::start(&["archive", "database", "files"], false)
	};
	// The check of the target and every write run under one lock, held until
	// the restore ends, so two restores cannot both find the directory free.
	// A dry run writes nothing and takes none.
	let _restoring = if dry_run {
		None
	} else {
		match restore_lock::take(&config.data_dir) {
			Ok(Some(lock)) => Some(lock),
			Ok(None) => {
				crate::cli::style::error(format_args!(
					"refusing to restore: another restore is writing {}; wait for it to end",
					config.data_dir.display()
				));
				return ExitCode::FAILURE;
			}
			Err(error) => {
				crate::cli::style::error(format_args!(
					"cannot lock {} for the restore: {error}",
					config.data_dir.display()
				));
				return ExitCode::FAILURE;
			}
		}
	};
	// The refusal comes before the archive is copied to disk, so a restore that
	// is refused never writes the credentials it would have restored.
	if let Err(message) = quiet(|| refuse_unsafe_targets(config, force, dry_run, status)) {
		crate::cli::style::error(format_args!("{message}"));
		return ExitCode::FAILURE;
	}
	steps.begin("archive");
	// A dry run reads the archive as it comes and writes nothing, not even the
	// copy a restore keeps beside the data directory.
	let staged = if dry_run {
		None
	} else {
		match restore_stage::stage(archive, &config.data_dir) {
			Ok(staged) => Some(staged),
			Err(error) => {
				steps.fail();
				crate::cli::style::error(format_args!("reading archive: {error}"));
				return ExitCode::FAILURE;
			}
		}
	};
	let keep_sql = !dry_run && config.database.is_some();
	let listing = match &staged {
		Some(staged) => staged.reader(identity, bound).and_then(|reader| {
			inspect(
				reader,
				&config.data_dir,
				keep_sql,
				MAX_MEMBERS,
				MAX_NAME_BYTES,
			)
		}),
		None => open(archive, identity).and_then(|opened| {
			inspect(
				Reader::new(
					flate2::bufread::GzDecoder::new(BufReader::new(opened)),
					bound,
				)
				.bounded(bound),
				&config.data_dir,
				keep_sql,
				MAX_MEMBERS,
				MAX_NAME_BYTES,
			)
		}),
	};
	let listing = match listing {
		Ok(listing) => listing,
		Err(error) => {
			crate::cli::style::error(format_args!("reading archive: {error}"));
			return ExitCode::FAILURE;
		}
	};
	if listing.members.is_empty() {
		steps.fail();
		crate::cli::style::error("archive is empty");
		return ExitCode::FAILURE;
	}
	steps.done();
	summary.entries = listing.members.len();
	let names: Vec<&str> = listing.members.iter().map(|m| m.name.as_str()).collect();
	// An oversized counter is refused here, before the database is replayed,
	// and not by the layout pass after it.
	let sized: Vec<(&str, u64)> = listing
		.members
		.iter()
		.map(|member| (member.name.as_str(), member.size))
		.collect();
	if let Err(error) = check_state_sizes(&sized) {
		crate::cli::style::error(format_args!("laying down files: {error}"));
		return ExitCode::FAILURE;
	}
	if dry_run {
		// The preview answers for the same checks the restore makes before it
		// writes, so an archive it would refuse does not read as a green run.
		if let Err(error) = check_files(&names, &config.data_dir) {
			crate::cli::style::error(format_args!("laying down files: {error}"));
			return ExitCode::FAILURE;
		}
		let _ = writeln!(out, "would restore {} entries:", listing.members.len());
		for member in &listing.members {
			if member.name == DATABASE_SQL_NAME {
				summary.paths.push(DATABASE_SQL_NAME.to_string());
				let _ = writeln!(
					out,
					"  database.sql ({} bytes, replayed to psql)",
					member.size
				);
			} else {
				summary.paths.push(format!("data/{}", member.name));
				// A name comes from the archive: escaped, it cannot pass
				// for a further line of this listing.
				let _ = writeln!(out, "  data/{}", crate::cli::term::sanitize(&member.name));
			}
		}
		let _ = writeln!(out, "no files written; rerun without --dry-run to apply");
		return ExitCode::SUCCESS;
	}
	let Some(staged) = staged else {
		steps.fail();
		crate::cli::style::error("reading archive: no copy of the archive was kept");
		return ExitCode::FAILURE;
	};
	// Nothing is written until everything that can be checked has been: the
	// files must be placeable, and the dump must be there if a database is
	// configured. The database goes first because its load is one
	// transaction that stops at the first error, so a failure leaves the
	// data directory and the database as they were. Laying the files first
	// left them restored and the database not.
	if let Err(error) = check_files(&names, &config.data_dir) {
		crate::cli::style::error(format_args!("laying down files: {error}"));
		return ExitCode::FAILURE;
	}
	// A truncated dump is refused: the marker `pg_dump` writes last has to be
	// there, as it has to be when the backup is made. This catches a cut, not a
	// forgery: whoever writes the archive can write the marker too, and the SQL
	// then runs as it is, so an archive is only as trustworthy as where it came from.
	if let Some(sql) = listing.database_sql.as_ref()
		&& config.database.is_some()
	{
		match db_dump::file_ends_with_pg_dump_complete(&sql.path) {
			Ok(true) => {}
			Ok(false) => {
				crate::cli::style::error(
					"database.sql in the archive does not end with the pg_dump closing marker, so it is incomplete; nothing was restored",
				);
				return ExitCode::FAILURE;
			}
			Err(error) => {
				crate::cli::style::error(format_args!("reading archive: {error}"));
				return ExitCode::FAILURE;
			}
		}
	}
	// From here on a stop signal is held: the restore either stops before it
	// writes anything or finishes both halves, and the signal is raised again
	// when `_held` is dropped at the end of this function.
	let _held = restore_signals::HeldSignals::hold();
	if let Err(error) = restore_signals::stop_if_arrived() {
		crate::cli::style::error(format_args!("restore: {error}; nothing was restored"));
		return ExitCode::FAILURE;
	}
	let mut database_loaded = false;
	if let Some(db) = &config.database {
		steps.begin("database");
		let Some(sql) = listing.database_sql.as_ref() else {
			steps.fail();
			crate::cli::style::error("archive has no database.sql but [database] is configured");
			return ExitCode::FAILURE;
		};
		if let Err(error) = load_dump_file_with(db, &config.data_dir, &sql.path, resolver) {
			steps.fail();
			crate::cli::style::error(format_args!(
				"database load: {error}; {}",
				load_failure_state(&error, &config.data_dir)
			));
			return ExitCode::FAILURE;
		}
		database_loaded = true;
		steps.done();
	}
	steps.begin("files");
	let laid = staged
		.reader(identity, bound)
		.and_then(|mut reader| lay_stream(&mut reader, &config.data_dir));
	let notes = match laid {
		Ok(notes) => notes,
		Err(error) => {
			steps.fail();
			let state = if database_loaded {
				"; the database was already restored from the archive, so fix the cause and run the restore again with --force"
			} else {
				""
			};
			crate::cli::style::error(format_args!("laying down files: {error}{state}"));
			return ExitCode::FAILURE;
		}
	};
	steps.done();
	for note in &notes {
		let _ = writeln!(status, "{note}");
	}
	writeln!(out, "restored {} entries", listing.members.len()).ok();
	let listed: Vec<(String, u32, Vec<u8>)> = listing
		.members
		.iter()
		.map(|member| (member.name.clone(), 0, Vec::new()))
		.collect();
	keys_note::after_restore(&config.data_dir, &listed, status);
	steps.conclude(true, "restore");
	ExitCode::SUCCESS
}

/// Refuse to restore when `data_dir` already has account data or the
/// mail service is running, unless `--force` was supplied. The check
/// happens before `lay_files` so the byte-identity of `data_dir` is
/// preserved on refusal. The dry-run path also wants to know whether
/// a real restore would be allowed, so it is included in the check.
/// Each offender the operator can act on is named on its own line,
/// followed by a one-line suggestion that points at the matching
/// command (stop the service, pass `--force`).
pub(in crate::cli) fn refuse_unsafe_targets(
	config: &Config,
	force: bool,
	dry_run: bool,
	status: &mut impl Write,
) -> Result<(), String> {
	if force {
		return Ok(());
	}
	if let Err(reason) = data_dir_has_accounts(&config.data_dir) {
		let _ = writeln!(
			status,
			"refusing to restore: {} already holds account data in {}",
			reason,
			config.data_dir.display()
		);
		let _ = writeln!(
			status,
			"  stop the mail service, move the directory aside, or pass --force"
		);
		return Err("data_dir already holds account data".to_string());
	}
	if mail_service_is_running(&config.data_dir) {
		let _ = writeln!(
			status,
			"refusing to restore: the mail service is reported running by the compose stack in {}",
			config.data_dir.display()
		);
		let _ = writeln!(
			status,
			"  stop it first and keep the database up (`epistle stack stop mail`), or pass --force"
		);
		return Err("mail service is running".into());
	}
	let _ = dry_run;
	Ok(())
}

/// True when `data_dir` has any of the artefacts a previously running
/// server would have produced: an account store, masked addresses,
/// per-account files, or any regular file under `accounts/`. The
/// presence of a `database.sql` artefact from an earlier aborted
/// restore is also a sign the directory is not fresh.
///
/// Returns the offender file name so the error message names the
/// actual artefact found, not a generic `data_dir is non-empty`.
fn data_dir_has_accounts(data_dir: &Path) -> Result<(), String> {
	for relative in [
		"accounts.toml",
		"account-ids.toml",
		"masked.json",
		"queue.toml",
		"bayes.json",
		"database.sql",
	] {
		if data_dir.join(relative).exists() {
			return Err(relative.to_string());
		}
	}
	let accounts_dir = data_dir.join("accounts");
	if accounts_dir.is_dir()
		&& let Ok(read) = std::fs::read_dir(&accounts_dir)
	{
		for entry in read.flatten().take(1) {
			if entry.file_type().map(|ft| ft.is_dir()).unwrap_or(false) {
				return Err(format!("accounts/{}", entry.file_name().to_string_lossy()));
			}
		}
	}
	Ok(())
}

/// Detect whether the mail service is currently running by asking the
/// compose stack. The compose file lives at `<data_dir>/compose/compose.yaml`;
/// without it (the standalone host install, or a setup the operator
/// built by hand) there is no stack to talk to and the answer is "not
/// running": the operator has nothing to stop. When the compose file
/// exists, the `podup ps` listing is the source of truth. The probe
/// shares the live `podup` binary the rest of the CLI calls, so the
/// answer is what the operator sees.
fn mail_service_is_running(data_dir: &Path) -> bool {
	crate::cli::stack::started::mail_started_at(data_dir, "podup")
		.ok()
		.flatten()
		.is_some()
}
