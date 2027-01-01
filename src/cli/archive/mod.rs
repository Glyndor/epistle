//! `epistle archive`: inspect and operate on the per-account expunged-message
//! archive (`<account>/.archive/`), enabled by `[storage] deleted_retention_days`.
//!
//! The archive is opt-in: when the operator has not set a positive retention
//! window, the directory does not exist and every command exits with a
//! not-enabled error.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use uuid::Uuid;

use crate::config::Config;
use crate::directory_store::account_layout::{command_root, hold_recorded};
use crate::imap::archive::{self, ArchivedMessage};
use crate::util::path_component::AccountName;

use super::util::message_crypto;

/// Subcommands on the archive.
#[derive(Debug, clap::Subcommand)]
pub enum Subcommand {
	/// List every archived message for an account (id, mailbox, RFC 3339 time).
	List {
		/// Path to the configuration file.
		#[arg(long, value_name = "FILE", default_value = super::DEFAULT_CONFIG)]
		config: PathBuf,
		/// The account whose archive to list.
		#[arg(value_name = "ACCOUNT")]
		account: String,
		/// Print a JSON array of `{"id", "mailbox", "deleted_at"}` objects.
		#[arg(long)]
		json: bool,
	},
	/// Restore an archived message to its mailbox.
	///
	/// Restore an archived message to its original mailbox (or INBOX when that
	/// mailbox no longer exists). The restored message is appended as a new
	/// message with a fresh UID; the original `.eml` is removed from the
	/// archive.
	Restore {
		/// Path to the configuration file.
		#[arg(long, value_name = "FILE", default_value = super::DEFAULT_CONFIG)]
		config: PathBuf,
		/// The account the archived message belongs to.
		#[arg(value_name = "ACCOUNT")]
		account: String,
		/// The archived message id (UUID).
		#[arg(value_name = "ID")]
		id: Uuid,
	},
	/// Delete archived entries.
	///
	/// Without `--older-than-days`, every archived entry for the account is
	/// purged.
	Purge {
		/// Path to the configuration file.
		#[arg(long, value_name = "FILE", default_value = super::DEFAULT_CONFIG)]
		config: PathBuf,
		/// The account whose archive to purge.
		#[arg(value_name = "ACCOUNT")]
		account: String,
		/// Only purge entries older than N days. Without this flag, every
		/// entry is purged. The sweep uses the same threshold.
		#[arg(long, value_name = "DAYS")]
		older_than_days: Option<u64>,
		/// Skip the interactive confirmation. A non-interactive run
		/// without `--yes` is refused with exit code 2; on a terminal
		/// the operator is asked to type `y`.
		#[arg(long, short = 'y')]
		yes: bool,
	},
}

/// Dispatch a parsed subcommand.
pub(super) fn dispatch(
	subcommand: Subcommand,
	json: bool,
	out: &mut impl std::io::Write,
) -> ExitCode {
	match subcommand {
		Subcommand::List {
			config,
			account,
			json: leaf,
		} => match Config::load(&config) {
			Ok(config) => match message_crypto(&config) {
				Ok(crypto) => list(&config.data_dir, &account, &crypto, leaf || json, out),
				Err(code) => code,
			},
			Err(error) => error_exit(error),
		},
		Subcommand::Restore {
			config,
			account,
			id,
		} => match Config::load(&config) {
			Ok(config) => match message_crypto(&config) {
				Ok(crypto) => match crate::cli::trail::install(&config) {
					Ok(()) => {
						let owner = crate::cli::trail::identifier(&config, &account);
						restore(&config.data_dir, (&account, id, owner), &crypto, json, out)
					}
					Err(code) => code,
				},
				Err(code) => code,
			},
			Err(error) => error_exit(error),
		},
		Subcommand::Purge {
			config,
			account,
			older_than_days,
			yes,
		} => match Config::load(&config) {
			Ok(config) => purge(
				&config.data_dir,
				&account,
				(older_than_days, yes),
				json,
				out,
			),
			Err(error) => error_exit(error),
		},
	}
}

fn error_exit(error: impl std::fmt::Display) -> ExitCode {
	super::style::error(error);
	ExitCode::FAILURE
}

fn now_unix() -> u64 {
	SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.map(|d| d.as_secs())
		.unwrap_or(0)
}

fn list(
	data_dir: &Path,
	account: &str,
	_crypto: &crate::storage::MessageCrypto,
	json: bool,
	out: &mut impl std::io::Write,
) -> ExitCode {
	let Ok(account) = AccountName::new(account) else {
		super::style::error(format_args!("listing archive: invalid account name"));
		return ExitCode::FAILURE;
	};
	match command_root(data_dir, &account).and_then(|root| archive::list(&root)) {
		Ok(entries) if json => {
			let rows = entries
				.iter()
				.map(|entry| {
					serde_json::json!({
						"id": entry.id,
						"mailbox": entry.mailbox,
						"deleted_at": entry.deleted_at,
					})
				})
				.collect();
			super::json_out::print(out, &serde_json::Value::Array(rows))
		}
		Ok(entries) => {
			render_entries(&entries, out);
			ExitCode::SUCCESS
		}
		Err(error) => {
			super::style::error(format_args!("listing archive: {error}"));
			ExitCode::FAILURE
		}
	}
}

fn render_entries(entries: &[ArchivedMessage], out: &mut impl std::io::Write) {
	for entry in entries {
		let _ = writeln!(
			out,
			"{}\t{}\t{}",
			entry.id,
			entry.mailbox,
			crate::clock::rfc3339_or_epoch(entry.deleted_at)
		);
	}
	let _ = writeln!(out, "{} archived", entries.len());
}

fn restore(
	data_dir: &Path,
	(account, id, owner): (&str, Uuid, Option<crate::directory_store::AccountId>),
	crypto: &crate::storage::MessageCrypto,
	json: bool,
	out: &mut impl std::io::Write,
) -> ExitCode {
	// The restore resolves the account itself, held to the recorded identifiers.
	if let Err(error) = hold_recorded(data_dir) {
		super::style::error(format_args!("restoring archive entry: {error}"));
		return ExitCode::FAILURE;
	}
	match archive::restore(data_dir, account, id, crypto) {
		Ok(target) => {
			crate::api::audit::log_privilege_change_by_command(
				crate::api::audit::AuditEvent::ArchiveRestored,
				account,
				owner,
			);
			let mut report = super::json_out::Report::new(out, json);
			report.line(format_args!("restored {id} to {target}"));
			let fields = serde_json::json!({
				"account": account, "id": id.to_string(), "mailbox": target.to_string(),
			});
			report.change("restore", true, fields, None)
		}
		Err(error) => {
			super::style::error(format_args!("restoring archive entry: {error}"));
			ExitCode::FAILURE
		}
	}
}

fn purge(
	data_dir: &Path,
	account: &str,
	(older_than_days, yes): (Option<u64>, bool),
	json: bool,
	out: &mut impl std::io::Write,
) -> ExitCode {
	let Ok(parsed) = AccountName::new(account) else {
		super::style::error(format_args!("purging archive: invalid account name"));
		return ExitCode::FAILURE;
	};
	let account_root = match command_root(data_dir, &parsed) {
		Ok(root) => root,
		Err(error) => {
			super::style::error(format_args!("purging archive: {error}"));
			return ExitCode::FAILURE;
		}
	};
	let older_than_secs = older_than_days
		.map(|days| days.saturating_mul(86_400))
		.unwrap_or(0);
	let now = now_unix();
	// The archive module's `purge` skips entries newer than `older_than_secs`;
	// the default (`0`) matches "older than zero seconds", which is every
	// entry.
	let threshold = if older_than_secs == 0 {
		0
	} else {
		older_than_secs.saturating_sub(1)
	};
	// Count what the purge will take, with the purge's own test, so the
	// question carries the number. No selector purges everything, and the
	// question says "all" so nobody reads it as a partial cleanup.
	let doomed = match crate::imap::archive::list(&account_root) {
		Ok(entries) => entries
			.iter()
			.filter(|entry| now.saturating_sub(entry.deleted_at) > threshold)
			.count(),
		Err(error) => {
			super::style::error(format_args!("purging archive: {error}"));
			return ExitCode::FAILURE;
		}
	};
	let question = match older_than_days {
		Some(days) => format!(
			"Purge {doomed} archived entries older than {days} days for \"{account}\"? [y/N]"
		),
		None => format!("Purge all {doomed} archived entries for \"{account}\"? [y/N]"),
	};
	if let Err(code) = super::prompt::confirm_destructive("archive purge", &question, yes) {
		return code;
	}
	match archive::purge(&account_root, threshold, now) {
		Ok(removed) => {
			let mut report = super::json_out::Report::new(out, json);
			report.line(format_args!("purged {removed} archived entries"));
			let fields = serde_json::json!({ "account": account, "purged": removed });
			report.change("purge", removed > 0, fields, None)
		}
		Err(error) => {
			super::style::error(format_args!("purging archive: {error}"));
			ExitCode::FAILURE
		}
	}
}

#[cfg(test)]
mod tests;
