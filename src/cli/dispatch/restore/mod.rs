//! `epistle restore`: confirm, read the archive from stdin, replay it.
//! Kept out of `src/cli/dispatch/mod.rs` so the dispatch table stays under the
//! per-file line budget.

use std::path::PathBuf;
use std::process::ExitCode;

use crate::cli::{backup, style};
use crate::config::Config;

/// Run the `restore` subcommand: read the archive from stdin, load the
/// config, hand the stream to [`backup::run_restore_from`]. Lives here rather
/// than in the match arm so the dispatch table stays compact and the
/// per-file line budget keeps `src/cli/dispatch/mod.rs` under 500 code lines.
pub(in crate::cli) fn dispatch_restore(
	config: PathBuf,
	(force, dry_run, yes): (bool, bool, bool),
	max_size: Option<u64>,
	json: bool,
	identity: Option<PathBuf>,
) -> ExitCode {
	let config = match Config::load(&config) {
		Ok(config) => config,
		Err(error) => {
			style::error(error);
			return ExitCode::FAILURE;
		}
	};
	// Read before the question is asked: an identity that cannot be used fails
	// here.
	let identity = match identity.as_deref().map(backup::Identity::load).transpose() {
		Ok(identity) => identity,
		Err(error) => {
			style::error(error);
			return ExitCode::FAILURE;
		}
	};
	// stdin carries the archive, so the question is answered on the
	// terminal. `--yes` answers it; it never stands in for `--force`, and
	// the restore still refuses an unsafe target without `--force`.
	let question = format!(
		"Restore the archive on stdin into {}, replacing what is there? [y/N]",
		config.data_dir.display()
	);
	if !dry_run
		&& let Err(code) =
			crate::cli::prompt::confirm_destructive_on_terminal("restore", &question, yes)
	{
		return code;
	}
	// The archive is read from stdin as the restore needs it; the restore copies
	// it aside first, since it reads it twice, sealed as it came.
	// The header is read here, so the wrong identity is refused before the
	// restore looks at the disk.
	let checked = backup::check_header(crate::cli::prompt::stdin(), identity.as_ref());
	let mut input = match checked {
		Ok(input) => input,
		Err(error) => {
			style::error(format_args!("reading archive: {error}"));
			return ExitCode::FAILURE;
		}
	};
	if !json {
		return backup::run_restore_from(
			&config,
			&mut input,
			identity.as_ref(),
			force,
			dry_run,
			max_size,
			&mut std::io::stdout().lock(),
			&mut style::stderr(),
		);
	}
	let (code, summary) = backup::run_restore_reporting_from(
		&config,
		&mut input,
		identity.as_ref(),
		force,
		dry_run,
		max_size,
		&mut std::io::sink(),
		&mut style::stderr(),
	);
	if code != ExitCode::SUCCESS {
		return code;
	}
	crate::cli::json_out::print(
		&mut std::io::stdout().lock(),
		&restore_json(&summary, dry_run),
	)
}

/// The `--json` result of a restore: the entry count and, for a dry run,
/// the destination of each entry, as the restore itself counted them.
fn restore_json(summary: &backup::RestoreSummary, dry_run: bool) -> serde_json::Value {
	if !dry_run {
		return serde_json::json!({
			"result": "saved", "action": "restore", "entries": summary.entries,
		});
	}
	serde_json::json!({
		"result": "dry-run", "action": "restore", "entries": summary.entries,
		"paths": summary.paths,
	})
}

#[cfg(test)]
mod tests;
