//! `epistle search`: the status of the full-text index, a rebuild, and the
//! per-account switch. Only the index files are read; no message body is.

use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use clap::Subcommand;
use serde_json::{Value, json};

use crate::cli::json_out::Report;
use crate::search::{SearchError, rebuild};
use crate::storage::MessageCrypto;
use crate::util::path_component::AccountName;

/// One `epistle search` action.
#[derive(Clone, Debug, Subcommand)]
pub enum Action {
	/// Show the index of one account, or of every account.
	Status {
		/// The account; every account when omitted.
		account: Option<String>,
		/// Print one JSON document.
		#[arg(long)]
		json: bool,
	},
	/// Start a rebuild of the account's index; the indexer runs it.
	Rebuild {
		/// The account.
		account: String,
		/// Print one JSON document.
		#[arg(long)]
		json: bool,
	},
	/// Turn the index on for the account; a rebuild follows.
	On {
		/// The account.
		account: String,
		/// Print one JSON document.
		#[arg(long)]
		json: bool,
	},
	/// Turn the index off for the account and remove its files.
	Off {
		/// The account.
		account: String,
		/// Print one JSON document.
		#[arg(long)]
		json: bool,
	},
}

/// Run one action. `enabled` is `[search] index`; `data_dir` and `crypto` come
/// from the configuration.
pub fn run(
	data_dir: &Path,
	crypto: &MessageCrypto,
	enabled: bool,
	action: Action,
	out: &mut impl Write,
) -> ExitCode {
	match action {
		Action::Status { account, json } => {
			let accounts = match account {
				Some(name) => vec![name],
				None => crate::search::indexer::list_accounts(data_dir),
			};
			let mut rows = Vec::new();
			for account in &accounts {
				let Ok(root) = root_of(data_dir, account) else {
					return fail(out, &format!("unknown account {account}"));
				};
				// No identifier yet: the account waits for it and is not damaged.
				// A missing key is a fault of the configuration, not of the index:
				// it is not damaged either, and `error` says why it cannot be used.
				let (report, waiting, error) = match rebuild::inspect(&root, crypto) {
					Ok(report) => {
						let error = report.damaged.then(|| SearchError::Damaged.to_string());
						(report, false, error)
					}
					Err(SearchError::NoIdentifier) => (unopened(root.as_path(), false), true, None),
					Err(error @ SearchError::NoKey) => (
						unopened(root.as_path(), false),
						false,
						Some(error.to_string()),
					),
					Err(error) => (
						unopened(root.as_path(), true),
						false,
						Some(error.to_string()),
					),
				};
				rows.push(json!({
					"account": account,
					"enabled": enabled && !rebuild::is_disabled(root.as_path()),
					"messages": report.messages,
					"behind": report.behind,
					"indexed": report.indexed,
					"partial": report.partial,
					"needs_rebuild": report.needs_rebuild,
					"damaged": report.damaged,
					"too_large": report.too_large,
					"waiting": waiting,
					"error": error,
				}));
			}
			if json {
				let _ = writeln!(out, "{}", Value::Array(rows));
			} else {
				for row in &rows {
					let waiting = match row["waiting"].as_bool() {
						Some(true) => ", waiting for the account's identifier",
						_ => "",
					};
					let cannot = match row["error"].as_str() {
						Some(text) => format!(", cannot be used: {text}"),
						None => String::new(),
					};
					let _ = writeln!(
						out,
						"{}: enabled {}, messages {}, behind {}, indexed {}, partial {}, needs_rebuild {}, damaged {}, too_large {}{}{}",
						row["account"].as_str().unwrap_or_default(),
						row["enabled"],
						row["messages"],
						row["behind"],
						row["indexed"],
						row["partial"],
						row["needs_rebuild"],
						row["damaged"],
						row["too_large"],
						waiting,
						cannot,
					);
				}
			}
			ExitCode::SUCCESS
		}
		Action::Rebuild { account, json } => {
			if !enabled {
				return fail(
					out,
					"the search index is off: set [search] index = true first",
				);
			}
			let Ok(root) = root_of(data_dir, &account) else {
				return fail(out, &format!("unknown account {account}"));
			};
			match rebuild::request(&root) {
				Ok(job) => {
					let mut report = Report::new(out, json);
					report.line(format_args!("rebuild started, job {job}"));
					report.change(
						"rebuild",
						true,
						json!({ "account": account, "job": job }),
						None,
					)
				}
				Err(SearchError::Running(job)) => {
					fail(out, &format!("a rebuild is already running, job {job}"))
				}
				Err(error) => fail(out, &error.to_string()),
			}
		}
		Action::On { account, json } => switch(data_dir, &account, true, json, out),
		Action::Off { account, json } => switch(data_dir, &account, false, json, out),
	}
}

/// Turn the index on or off for one account.
fn switch(data_dir: &Path, account: &str, on: bool, json: bool, out: &mut impl Write) -> ExitCode {
	let Ok(root) = root_of(data_dir, account) else {
		return fail(out, &format!("unknown account {account}"));
	};
	let was_on = !rebuild::is_disabled(root.as_path());
	match rebuild::set_account(&root, on) {
		Ok(()) => {
			let changed = was_on != on;
			Report::new(out, json).change(
				if on { "on" } else { "off" },
				changed,
				json!({ "account": account, "enabled": on }),
				None,
			)
		}
		Err(error) => fail(out, &error.to_string()),
	}
}

/// The inspection of an account whose index cannot be opened: no message is
/// counted, but whether index files exist and whether the account is too large
/// are still told, and `damaged` as the caller found it.
fn unopened(root: &Path, damaged: bool) -> rebuild::Inspection {
	rebuild::Inspection {
		indexed: rebuild::has_segments(root),
		too_large: rebuild::too_large(root),
		damaged,
		..rebuild::Inspection::default()
	}
}

/// The account root of `name`, or an error when there is no such account: the
/// name must be valid and its directory must exist.
fn root_of(
	data_dir: &Path,
	name: &str,
) -> std::io::Result<crate::util::path_component::AccountRoot> {
	let root = AccountName::new(name)
		.map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error.to_string()))?
		.root(data_dir)?;
	if root.as_path().is_dir() {
		Ok(root)
	} else {
		Err(std::io::Error::new(
			std::io::ErrorKind::NotFound,
			"no such account",
		))
	}
}

fn fail(out: &mut impl Write, message: &str) -> ExitCode {
	let _ = writeln!(out, "error: {message}");
	ExitCode::FAILURE
}

#[cfg(test)]
mod tests;
