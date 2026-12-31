//! `epistle updates`: check for a newer release now, and switch the daily
//! check off or on.

use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use clap::Subcommand;
use serde_json::json;
use toml_edit::Value as TomlValue;

use crate::cli::resource;
use crate::cli::stack::StackAction;
use crate::config::Config;
use crate::updates::{CURRENT, Source, standing};

#[cfg(test)]
mod tests;

/// Update check actions.
#[derive(Debug, Clone, Copy, Subcommand)]
pub enum UpdatesCli {
	/// Ask for the release index now and say how to upgrade.
	Check,
	/// Switch the daily check on again.
	Enable,
	/// Switch the daily check off: the server no longer asks.
	Disable,
}

const DISABLED: &str = "the update check is off; run `epistle updates enable` first";

const HARNESS: &str = "an `epistle local` directory holds everything outbound, so it asks for no \
	release list";

pub(in crate::cli) fn run(path: &Path, action: UpdatesCli, dry_run: bool, json: bool) -> ExitCode {
	resource::exit_resource(execute_with(
		path,
		action,
		dry_run,
		json,
		&mut std::io::stdout().lock(),
		&mut crate::cli::style::stderr(),
		Source::release,
		crate::cli::stack::run,
	))
}

#[allow(clippy::too_many_arguments)]
fn execute_with(
	path: &Path,
	action: UpdatesCli,
	dry_run: bool,
	json: bool,
	out: &mut impl Write,
	status: &mut impl Write,
	source: impl FnOnce(&str) -> Result<Source, String>,
	restart: impl FnOnce(&Config, StackAction) -> ExitCode,
) -> Result<ExitCode, resource::ResourceError> {
	let enabled = match action {
		UpdatesCli::Check => {
			// The harness holds outbound only in the memory of its own
			// process, so its directory is told apart by the marker file.
			if path
				.parent()
				.is_some_and(|dir| dir.join(crate::cli::local::MARKER_FILE).is_file())
			{
				return Ok(crate::cli::exit::policy(HARNESS));
			}
			let config = Config::load(path)
				.map_err(|error| resource::ResourceError::Failure(error.to_string()))?;
			if !config.updates.check {
				return Ok(crate::cli::exit::policy(DISABLED));
			}
			let source = source(&config.updates.url)?;
			check(&config, &source, json, out)?;
			return Ok(ExitCode::SUCCESS);
		}
		UpdatesCli::Enable => true,
		UpdatesCli::Disable => false,
	};
	let _held =
		crate::cli::service::lock::acquire(path).map_err(resource::ResourceError::Failure)?;
	let edit = resource::Edit {
		label: "updates",
		action: if enabled { "enable" } else { "disable" },
		fields: json!({ "check": enabled }),
		json,
	};
	resource::apply_edit(
		path,
		dry_run,
		edit,
		out,
		status,
		restart,
		|document, config| {
			// Already on: no empty table is added for it.
			if enabled && config.updates.check {
				return Ok(());
			}
			let value = (!enabled).then(|| TomlValue::from(false));
			document
				.set_table_fields(&["updates"], &[("check", value)])
				.map_err(resource::ResourceError::Failure)
		},
	)
}

/// Ask `source` now and print where this server stands.
fn check(config: &Config, source: &Source, json: bool, out: &mut impl Write) -> Result<(), String> {
	let runtime = tokio::runtime::Runtime::new()
		.map_err(|error| format!("cannot start async runtime: {error}"))?;
	let now = crate::updates::task::unix_now();
	let state = runtime
		.block_on(crate::updates::check(&config.data_dir, source, now))
		.map_err(|failure| failure.to_string())?;
	let index = state
		.index
		.ok_or_else(|| "no release index was recorded".to_string())?;
	let found = standing(&index, CURRENT);
	let upgrade = found
		.available
		.then(|| crate::updates::upgrade_command(Path::new("/")))
		.flatten();
	let too_old = index.too_old(now);
	if json {
		let value = json!({
			"current": CURRENT,
			"latest": found.latest,
			"update_available": found.available,
			"security_update": found.security.is_some(),
			"note": found.note,
			"checked_at": state.checked_at.map(crate::clock::rfc3339),
			"list_date": index.date,
			"upgrade": upgrade,
		});
		return resource::json(out, &value);
	}
	let write = |error: std::io::Error| error.to_string();
	let Some(latest) = found.latest.as_ref().filter(|_| found.available) else {
		return if too_old {
			writeln!(
				out,
				"unknown: the release list is from {}, too old to say that no newer release exists",
				index.date
			)
		} else {
			writeln!(
				out,
				"up to date: no release is newer than {CURRENT} in the list of {}",
				index.date
			)
		}
		.map_err(write);
	};
	let security = if found.security.is_some() {
		" (fixes a security problem)"
	} else {
		""
	};
	writeln!(
		out,
		"a release exists: {latest}{security}; this server runs {CURRENT}"
	)
	.map_err(write)?;
	if !found.note.is_empty() {
		writeln!(out, "{}", crate::cli::term::sanitize(&found.note)).map_err(write)?;
	}
	match upgrade {
		Some(command) => writeln!(out, "upgrade with: {command}"),
		None => writeln!(out, "upgrade epistle the way it was installed"),
	}
	.map_err(write)
}
