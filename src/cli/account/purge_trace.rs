//! `epistle account purge-trace NAME`: delete the data a name left on disk.
//!
//! An account that went away without `account remove` (cut from `mail.toml`,
//! dropped from the SQL or LDAP directory) leaves its mailbox and what hangs
//! from it. A new account cannot take the name until that is gone, so this is
//! the one command that deletes it (the dispatcher holds the store exclusively
//! for it, so nothing can create an account meanwhile). It refuses a name any account still holds,
//! and a name it cannot prove free: an origin that does not answer stops it.
//! Any account whose name shares the markers of this one counts as holding it.

use std::path::Path;
use std::process::ExitCode;

use crate::cli::{exit, json_out, prompt, style};
use crate::config::Config;
use crate::directory_store::trace;
use crate::util::path_component::AccountName;

/// Run `account purge-trace`.
pub(super) fn run(
	config_path: &Path,
	name: &str,
	yes: bool,
	out: &mut impl std::io::Write,
	json: bool,
) -> ExitCode {
	if AccountName::new(name).is_err() {
		return exit::refused("not a name that can be an account directory");
	}
	let shown = crate::cli::term::sanitize(name);
	let config = match Config::load(config_path) {
		Ok(config) => config,
		Err(error) => {
			style::error(error);
			return ExitCode::FAILURE;
		}
	};
	let runtime = match tokio::runtime::Runtime::new() {
		Ok(runtime) => runtime,
		Err(error) => {
			style::error(format_args!("cannot start async runtime: {error}"));
			return ExitCode::FAILURE;
		}
	};
	let known = match runtime.block_on(trace::known::names(&config)) {
		Ok(known) => known,
		Err(error) => {
			style::error(format_args!(
				"account {shown}: {error}; whether the name is free is unknown, nothing was deleted"
			));
			return ExitCode::FAILURE;
		}
	};
	if trace::known::claims(&known, name) {
		return exit::policy(format_args!(
			"account {shown} exists; remove it with `epistle account remove`, \
			 purge-trace is for a name no account holds"
		));
	}
	let found = match trace::found(&config.data_dir, name) {
		Ok(found) => found,
		Err(error) => {
			style::error(format_args!("account {shown}: {error}"));
			return ExitCode::FAILURE;
		}
	};
	let mut report = json_out::Report::new(out, json);
	if found.is_empty() {
		report.line(format_args!(
			"account {shown}: no data on disk, nothing to delete"
		));
		let fields = serde_json::json!({ "account": name, "removed": [] });
		return report.change("purge-trace", false, fields, None);
	}
	let question = format!(
		"Delete {} left by the account {shown}? It cannot be recovered.",
		found.join(", ")
	);
	if let Err(code) = prompt::confirm_destructive("account-purge-trace", &question, yes) {
		return code;
	}
	let removed = match trace::purge(&config.data_dir, name) {
		Ok(removed) => removed,
		Err(error) => {
			style::error(format_args!("account {shown}: {error}"));
			return ExitCode::FAILURE;
		}
	};
	for label in &removed {
		report.line(format_args!("removed {label}"));
	}
	let fields = serde_json::json!({ "account": name, "removed": removed });
	report.change("purge-trace", true, fields, None)
}

#[cfg(test)]
mod tests;
