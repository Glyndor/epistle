//! `epistle storage tenant-ids`: keep a tenant's identifier when its name in
//! `mail.toml` changes.

use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use clap::Subcommand;
use serde_json::json;

use crate::config::Config;
use crate::tenant_ids::TenantIds;

#[cfg(test)]
mod tests;

/// Tenant identifier actions.
#[derive(Debug, Subcommand)]
pub enum TenantIdsCli {
	/// Keep a tenant's identifier, and what is kept by it, when its `name`
	/// changes.
	///
	/// The server tells tenants apart by an identifier it gives to each name
	/// the first time it starts with it. A name that changes in `mail.toml`
	/// without this command is a new tenant: the old one is retired, and its
	/// suppression list is moved to `suppression/tenants/orphans/`. Change
	/// `name` in `mail.toml`, run this with the old and the new name, then
	/// restart the server.
	Rename {
		/// The name the tenant had.
		from: String,
		/// The name the tenant has in `mail.toml` now.
		to: String,
	},
}

/// Run a tenant identifier action against the configuration at `path`.
pub(in crate::cli) fn run(
	path: &Path,
	action: TenantIdsCli,
	dry_run: bool,
	json: bool,
	out: &mut impl Write,
	status: &mut impl Write,
) -> ExitCode {
	let config = match Config::load(path) {
		Ok(config) => config,
		Err(error) => return fail(status, error),
	};
	let TenantIdsCli::Rename { from, to } = action;
	rename(&config, &from, &to, dry_run, json, out, status)
}

fn rename(
	config: &Config,
	from: &str,
	to: &str,
	dry_run: bool,
	json: bool,
	out: &mut impl Write,
	status: &mut impl Write,
) -> ExitCode {
	let has = |name: &str| {
		config
			.tenants
			.iter()
			.any(|tenant| tenant.name.as_deref() == Some(name))
	};
	if from == to {
		return fail(status, "the old and the new name are the same");
	}
	if !has(to) {
		return fail(
			status,
			format!("mail.toml has no [[tenant]] named \"{to}\"; change its name there first"),
		);
	}
	if has(from) {
		return fail(
			status,
			format!("mail.toml still has a [[tenant]] named \"{from}\"; it would be two tenants"),
		);
	}
	let id = match TenantIds::rename(&config.data_dir, from, to, dry_run) {
		Ok(id) => id,
		Err(error) => return fail(status, error),
	};
	let written = if json {
		writeln!(
			out,
			"{}",
			json!({
				"action": "rename",
				"dry_run": dry_run,
				"from": from,
				"to": to,
				"id": id.to_string(),
			})
		)
	} else if dry_run {
		writeln!(
			out,
			"would rename tenant \"{from}\" to \"{to}\", keeping {id}"
		)
	} else {
		writeln!(
			out,
			"renamed tenant \"{from}\" to \"{to}\", keeping {id}; restart the server"
		)
	};
	match written {
		Ok(()) => ExitCode::SUCCESS,
		Err(_) => ExitCode::FAILURE,
	}
}

fn fail(status: &mut impl Write, error: impl std::fmt::Display) -> ExitCode {
	crate::cli::style::error_to(status, error);
	ExitCode::FAILURE
}
