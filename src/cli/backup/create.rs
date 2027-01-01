//! The `epistle backup` subcommand: plan the files, dump the database, and
//! write the tar.gz one file at a time, then emit the warnings.

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use flate2::Compression;
use flate2::write::GzEncoder;

use super::HeldSignals;
use super::collect::{Plan, plan_files, warn_externally_referenced};
use super::db_dump::{self, DATABASE_SQL_NAME, DUMP_ROOM, collect_dump_file_with};
use super::keys_note;
use super::restore_stage::Staged;
use super::sealed::{Recipient, SealWriter};
use super::tar_format::{Writer, member_len, recorded_size};
use crate::cli::term::live::{Steps, quiet};
use crate::config::Config;
use crate::util::fs_walk::rooted;

/// What `backup` says when the archive it wrote is not encrypted.
const NOT_ENCRYPTED: &str = "this archive is not encrypted: it holds live private keys, passwords in the form the server keeps them and mail. To encrypt archives, make a key pair with `epistle backup keygen` and set `[backup] encrypt_to` or pass `--encrypt-to`";

/// [`run_to`] with the recipient the configuration names.
#[cfg(test)]
pub(in crate::cli) fn run(
	config: &Config,
	out: &mut impl Write,
	warnings: &mut impl Write,
) -> ExitCode {
	run_with(config, out, warnings, &db_dump::default_program_resolver)
}

/// Write the archive, sealed for the recipient in `encrypt_to` or, without
/// one, in `[backup] encrypt_to`.
pub(in crate::cli) fn run_to(
	config: &Config,
	encrypt_to: Option<&Path>,
	out: &mut impl Write,
	warnings: &mut impl Write,
) -> ExitCode {
	create(
		config,
		encrypt_to,
		out,
		warnings,
		&db_dump::default_program_resolver,
	)
}

/// Same as [`run`] with a custom program resolver, which tests use to point
/// `pg_dump` and `psql` at a stub in a tempdir without touching the process
/// `PATH`.
#[cfg(test)]
pub(in crate::cli) fn run_with(
	config: &Config,
	out: &mut impl Write,
	warnings: &mut impl Write,
	resolver: &dyn Fn(&str) -> Option<PathBuf>,
) -> ExitCode {
	create(config, None, out, warnings, resolver)
}

/// Run the `backup` subcommand. Builds the entries, writes the tar.gz, emits
/// warnings. A configured database whose dump cannot be taken is a hard
/// error: an archive without the database is worse than no archive, because
/// the operator only finds out at restore time that the accounts and the
/// antispam state are gone.
fn create(
	config: &Config,
	encrypt_to: Option<&Path>,
	out: &mut impl Write,
	warnings: &mut impl Write,
	resolver: &dyn Fn(&str) -> Option<PathBuf>,
) -> ExitCode {
	// Read before anything else: a recipient that cannot be used fails the
	// backup with nothing written, never an unencrypted archive.
	let recipient = match encrypt_to
		.or(config.backup.encrypt_to.as_deref())
		.map(Recipient::load)
		.transpose()
	{
		Ok(recipient) => recipient,
		Err(error) => {
			crate::cli::style::error(error);
			return ExitCode::FAILURE;
		}
	};
	// A rotation in progress changes the stores and keeps its new secrets on
	// disk; the backup waits for it rather than catching it half way. The
	// lock lives in the rotation's directory, which only a rotation creates.
	// A backup writes nothing into the data directory except its dump file, and
	// that file goes into the staging folder only when the parent cannot be
	// written. A rotation that starts
	// for the first time during a backup is not waited for, and its secrets
	// stay out of the archive all the same (`collect::archived_from_rotation`).
	// The journal of a run is kept until its report is written, and a backup
	// taken while it is there would restore steps whose secrets it lacks, so a
	// backup also refuses while a journal is in the directory.
	let _rotation = if config.data_dir.join("rotate").is_dir() {
		match crate::cli::rotate::lock(&config.data_dir) {
			Ok(Some(lock)) if !crate::cli::rotate::journal_pending(&config.data_dir) => Some(lock),
			Ok(Some(_)) => {
				crate::cli::style::error(
					"a rotation was cut short and has not been finished; run `epistle rotate --all` to finish it, then back up",
				);
				return ExitCode::FAILURE;
			}
			Ok(None) => {
				crate::cli::style::error(
					"an `epistle rotate` is running on this server; back up once it has finished",
				);
				return ExitCode::FAILURE;
			}
			Err(error) => {
				crate::cli::style::error(error);
				return ExitCode::FAILURE;
			}
		}
	} else {
		None
	};
	// A stop signal is held until the dump file is gone: the file is removed
	// when `dump` is dropped, which happens before this guard does, and the
	// signal is then raised again. A signal that comes during the backup stops
	// it at the next safe point, so the file does not outlive the run.
	let _held = HeldSignals::hold();
	let mut steps = Steps::start(&["files", "database", "archive"], false);
	steps.begin("files");
	let plan = match plan_files(&config.data_dir) {
		Ok(plan) => plan,
		Err(error) => {
			steps.fail();
			crate::cli::style::error(format_args!("reading data dir: {error}"));
			return ExitCode::FAILURE;
		}
	};
	steps.done();
	let mut dump = None;
	if let Some(db) = &config.database {
		steps.begin("database");
		match collect_dump_file_with(db, &config.data_dir, resolver, DUMP_ROOM) {
			Ok(staged) => dump = Some(staged),
			Err(error) => {
				steps.fail();
				crate::cli::style::error(format_args!("database dump: {error}"));
				return ExitCode::FAILURE;
			}
		}
		steps.done();
	}
	steps.begin("archive");
	// The size the archive records is the size of the tar as it is written. A
	// file that is longer when it is read than when it was listed is cut to
	// its listed size, so the record is never too small.
	let members: u64 = plan
		.files
		.iter()
		.map(|file| member_len(&file.name, file.len))
		.sum::<u64>()
		+ dump
			.as_ref()
			.map_or(0, |staged| member_len(DATABASE_SQL_NAME, staged.len));
	let recorded = recorded_size(members);
	let written = quiet(|| -> std::io::Result<_> {
		let Some(recipient) = &recipient else {
			return write_archive_with_dump(out, &plan, dump.as_ref(), recorded);
		};
		let mut sealed = SealWriter::new(out, recipient)?;
		let counts = write_archive_with_dump(&mut sealed, &plan, dump.as_ref(), recorded)?;
		sealed.finish()?;
		Ok(counts)
	});
	let counts = match written {
		Ok(counts) => counts,
		Err(error) => {
			steps.fail();
			crate::cli::style::error(format_args!("building archive: {error}"));
			return ExitCode::FAILURE;
		}
	};
	steps.done();
	if counts.vanished > 0 {
		let noun = if counts.vanished == 1 {
			"file vanished"
		} else {
			"files vanished"
		};
		crate::cli::style::warn_to(
			warnings,
			format_args!(
				"{} {noun} while the backup ran and {} not in this archive",
				counts.vanished,
				if counts.vanished == 1 { "is" } else { "are" }
			),
		);
	}
	if recipient.is_none() {
		crate::cli::style::warn_to(warnings, NOT_ENCRYPTED);
	}
	warn_externally_referenced(config, &counts.written, warnings);
	keys_note::after_backup(&config.data_dir, warnings);
	let summary = format!("backed up {} files for this instance", counts.written);
	if steps.is_live() {
		steps.conclude(true, &summary);
	} else {
		eprintln!("{summary}");
	}
	ExitCode::SUCCESS
}

/// What an archive holds, and what was left out of it.
pub(super) struct Counts {
	/// Members written, the database dump included.
	written: usize,
	/// Files listed for the archive that were gone by the time they were read.
	vanished: usize,
}

/// Write the archive to `out` with the database dump read from its file as the
/// archive reaches it, so the dump is never held in memory.
fn write_archive_with_dump(
	out: &mut impl Write,
	plan: &Plan,
	dump: Option<&Staged>,
	recorded: u64,
) -> std::io::Result<Counts> {
	let mut file = dump
		.map(|staged| File::open(&staged.path).map(|file| (file, staged.len)))
		.transpose()?;
	write_archive(
		out,
		plan,
		file.as_mut()
			.map(|(file, len)| (file as &mut dyn Read, *len)),
		recorded,
	)
}

/// Write the archive to `out`: each planned file is opened when its turn
/// comes and copied in, and the database dump follows the files. The dump is
/// read from `dump`, which holds its reader and the number of bytes it has.
pub(super) fn write_archive(
	out: &mut impl Write,
	plan: &Plan,
	dump: Option<(&mut dyn Read, u64)>,
	recorded: u64,
) -> std::io::Result<Counts> {
	let mut writer = Writer::new(GzEncoder::new(out, Compression::default()), Some(recorded))?;
	let mut counts = Counts {
		written: 0,
		vanished: plan.vanished,
	};
	for file in &plan.files {
		let mut handle = match rooted::open(&plan.root, &file.path) {
			Ok(handle) => handle,
			Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
				counts.vanished += 1;
				continue;
			}
			// A name that is not one plain UTF-8 name is left out, with a
			// warning, instead of failing the whole backup.
			Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => {
				crate::util::fs_walk::warn_skipped(&file.path);
				continue;
			}
			Err(error) => return Err(error),
		};
		let len = handle.metadata()?.len().min(file.len);
		writer.member(&file.name, file.mode, len, &mut handle)?;
		counts.written += 1;
	}
	if let Some((mut source, len)) = dump {
		writer.member(DATABASE_SQL_NAME, 0o644, len, &mut source)?;
		counts.written += 1;
	}
	writer.finish()?.finish()?;
	Ok(counts)
}
