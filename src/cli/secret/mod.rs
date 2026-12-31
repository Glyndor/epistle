//! `epistle secret`: seal the credentials of the configuration with the
//! storage key, and take the seal off again.

use std::io::{BufRead, Write};
use std::path::Path;
use std::process::ExitCode;

use clap::Subcommand;
use serde_json::json;

use crate::cli::Command;
use crate::cli::resource::{self, ResourceError};
use crate::config::Config;
use crate::config::sealed;
use crate::storage::{KeyOwner, MessageCrypto};

mod protected;
mod rewrite;
mod shared;

#[cfg(test)]
mod tests;

pub(super) use rewrite::seal_written;

/// Secret actions.
#[derive(Debug, Subcommand)]
pub enum SecretCli {
	/// Seal one secret read from stdin, or every secret of the configuration.
	///
	/// Without `--all`, one line is read from stdin and its sealed form
	/// printed, to be written where the plain value would be. `--all` rewrites
	/// every inline value, and every secret file under the directory of the
	/// configuration file, in place; what it leaves as it is, it lists. A
	/// sealed file outside that directory is sealed again too when a retired
	/// key sealed it.
	Seal {
		/// Rewrite the configuration and its secret files.
		#[arg(long)]
		all: bool,
	},
	/// Write every sealed secret in the clear again.
	///
	/// A release that does not know the sealed form needs this before it
	/// starts; `epistle stack rollback` runs it.
	Unseal,
}

/// The lines that tell the operator which secrets of `config` are readable
/// while a storage key exists. Settings are named, values never.
pub(super) fn notices(config: &Config) -> Vec<String> {
	if config.sealing.plain.is_empty() {
		return Vec::new();
	}
	let split = certificates_split(&config.data_dir);
	config
		.sealing
		.plain
		.iter()
		.map(|name| {
			if split && name.starts_with("dns") {
				format!(
					"{name} stays unsealed: the certificates container reads it and has no \
					 storage key; keep the file owner-only"
				)
			} else {
				format!(
					"{name} is stored in plaintext although a storage key is configured; \
					 `epistle secret seal` seals it"
				)
			}
		})
		.collect()
}

/// Whether the stack runs the certificates container, which holds the DNS
/// credential and no storage key. A compose file that cannot be read counts
/// as one that does, so that nothing it needs is sealed.
fn certificates_split(data_dir: &Path) -> bool {
	let compose = crate::cli::init::compose_file_path(data_dir);
	crate::cli::stack::certs::runs_certs(&compose).unwrap_or(true)
}

/// Whether the file at `path` holds a sealed value now. Read it before a new
/// secret is written over it: the write replaces what this reports.
pub(super) fn holds_sealed(path: &Path) -> bool {
	sealed::read_bounded(path).is_ok_and(|text| sealed::is_sealed(text.trim()))
}

/// The bytes `--store-token` writes for the DNS token `token`: the sealed form
/// when the configuration seals or the value being replaced is sealed
/// (`was_sealed`, see [`holds_sealed`]), and the token as it is otherwise, or
/// when a certificates container reads the file.
pub(super) fn stored_token(
	config: &Config,
	token: &str,
	was_sealed: bool,
) -> Result<String, String> {
	let setting = "the DNS token";
	if certificates_split(&config.data_dir) {
		if sealed::is_sealed(token.trim()) {
			return Err(sealed::unstorable(setting));
		}
		return Ok(token.to_string());
	}
	sealed::seal_new(config, setting, token.trim(), was_sealed)
}

/// The keys of `config`, when they can seal.
fn sealing_keys(config: &Config) -> Result<MessageCrypto, String> {
	let crypto = MessageCrypto::from_full_config(config).map_err(|error| error.to_string())?;
	if crypto
		.key_listing()
		.iter()
		.any(|(owner, _)| *owner == KeyOwner::Server)
	{
		Ok(crypto)
	} else {
		Err("no [storage] key is configured; there is nothing to seal with".into())
	}
}

/// Run `epistle secret` from the parsed command line.
pub(super) fn dispatch(command: Command) -> ExitCode {
	match command {
		Command::Secret {
			config,
			dry_run,
			json,
			action,
		} => run(&config, action, dry_run, json),
		_ => ExitCode::FAILURE,
	}
}

fn run(path: &Path, action: SecretCli, dry_run: bool, json: bool) -> ExitCode {
	resource::exit_resource(execute_with(
		path,
		action,
		dry_run,
		json,
		&mut std::io::stdin().lock(),
		&mut std::io::stdout().lock(),
	))
}

fn execute_with(
	path: &Path,
	action: SecretCli,
	dry_run: bool,
	json: bool,
	input: &mut dyn BufRead,
	out: &mut impl Write,
) -> Result<ExitCode, ResourceError> {
	let load = || Config::load(path).map_err(|error| ResourceError::Failure(error.to_string()));
	let (verb, mode) = match action {
		SecretCli::Seal { all: false } => {
			if dry_run {
				return Err(ResourceError::Refusal("--dry-run goes with --all".into()));
			}
			// Read leniently: a secret setting that holds a text beginning with
			// the reserved prefix is mended with the value this prints.
			let config = Config::load_lenient(path)
				.map_err(|error| ResourceError::Failure(error.to_string()))?;
			let crypto = sealing_keys(&config)?;
			// One byte past the largest file a secret is read from: longer input is
			// refused without being taken in.
			let mut bounded = std::io::Read::take(&mut *input, 64 * 1024 + 1);
			let secret = resource::read_secret(&mut bounded, "secret")?;
			let value = sealed::seal(&crypto, &secret)?;
			if json {
				let object = json!({ "action": "secret seal", "sealed": value });
				resource::json(out, &object)?;
			} else {
				writeln!(out, "{value}").map_err(|error| error.to_string())?;
			}
			return Ok(ExitCode::SUCCESS);
		}
		SecretCli::Seal { all: true } => {
			sealing_keys(&load()?)?;
			("seal", rewrite::Mode::Seal)
		}
		SecretCli::Unseal => ("unseal", rewrite::Mode::Unseal),
	};
	let outcome = rewrite::rewrite(path, mode, dry_run)?;
	if json {
		let left: Vec<_> = outcome
			.left
			.iter()
			.map(|(setting, reason)| json!({ "setting": setting, "reason": reason }))
			.collect();
		let object = json!({
			"action": format!("secret {verb}"),
			"dry_run": dry_run,
			"changed": outcome.changed,
			"left": left,
			"retired_key_needed": outcome.retired,
		});
		resource::json(out, &object)?;
		return Ok(ExitCode::SUCCESS);
	}
	let done = match (verb, dry_run) {
		("seal", false) => "sealed",
		("seal", true) => "would seal",
		(_, false) => "unsealed",
		(_, true) => "would unseal",
	};
	for setting in &outcome.changed {
		writeln!(out, "{done}\t{setting}").map_err(|error| error.to_string())?;
	}
	for (setting, reason) in &outcome.left {
		writeln!(out, "left\t{setting}\t{reason}").map_err(|error| error.to_string())?;
	}
	if !outcome.retired.is_empty() {
		writeln!(
			out,
			"warning\tdo not remove a key from [storage] retired_key_files yet: these are, or may \
			 be, still sealed under one: {}",
			outcome.retired.join(", ")
		)
		.map_err(|error| error.to_string())?;
	}
	if outcome.changed.is_empty() {
		writeln!(out, "nothing to {verb}").map_err(|error| error.to_string())?;
	}
	Ok(ExitCode::SUCCESS)
}
