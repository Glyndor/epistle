//! `epistle audit list`: the audit log `[audit] keep_days` keeps, newest
//! first, through the same selection as `GET /api/v1/audit`.

use std::io::Write;
use std::process::ExitCode;

use clap::{Args, Subcommand};
use serde_json::Value;

use super::style;
use super::term::table::Table;
use crate::config::Config;
use crate::directory_store::AccountStore;
use crate::storage::audit_log::{self, Request, Selection};

#[cfg(test)]
mod tests;

/// Actions on the audit log.
#[derive(Debug, Subcommand)]
pub enum AuditCli {
	/// List the stored audit events, newest first.
	///
	/// One line per event: the time as RFC 3339 UTC, the event, the label of
	/// the API key, the account as the pseudonym the logs use and the domain.
	/// `--json` prints the events whole.
	List(ListArgs),
}

/// `epistle audit list` arguments.
#[derive(Debug, Default, Args)]
pub struct ListArgs {
	/// Only this event, such as `key.created`.
	#[arg(long)]
	pub event: Option<String>,
	/// Only the changes of the API key with this label.
	#[arg(long)]
	pub key: Option<String>,
	/// Only this account: its name, or the `acct-` pseudonym the logs use.
	#[arg(long)]
	pub account: Option<String>,
	/// Only the events that name this domain.
	#[arg(long)]
	pub domain: Option<String>,
	/// The first UTC day, `YYYY-MM-DD`.
	#[arg(long, value_name = "DAY")]
	pub from: Option<String>,
	/// The last UTC day, `YYYY-MM-DD`; today by default.
	#[arg(long, value_name = "DAY")]
	pub to: Option<String>,
	/// The most events to print: 50 by default, at most 500.
	#[arg(long, value_name = "N")]
	pub limit: Option<usize>,
}

/// Run one `epistle audit` action, printing to `out`.
pub(super) fn run(config: &Config, action: AuditCli, json: bool, out: &mut impl Write) -> ExitCode {
	let AuditCli::List(args) = action;
	// The account filter needs the pseudonym key of the server and the
	// identifier the account holds.
	let accounts = match &args.account {
		Some(_) => {
			if let Err(error) = crate::log_id::init(&config.data_dir) {
				style::error(format_args!("cannot open the log pseudonym key: {error}"));
				return ExitCode::FAILURE;
			}
			match AccountStore::open(
				&config.data_dir,
				config.domains.clone(),
				config.domain_aliases.clone(),
				config.accounts.clone(),
			) {
				Ok(store) => Some(store),
				Err(error) => {
					style::error(error);
					return ExitCode::FAILURE;
				}
			}
		}
		None => None,
	};
	let request = Request {
		event: args.event,
		key: args.key,
		account: args.account,
		domain: args.domain,
		from: args.from,
		to: args.to,
		limit: args.limit,
		cursor: None,
	};
	let today = crate::storage::delivery_log::now_epoch() / 86_400;
	let id_of = |name: &str| accounts.as_ref().and_then(|store| store.account_id(name));
	let mut selection = match Selection::new(&request, today, id_of) {
		Ok(selection) => selection,
		Err(invalid) => return super::exit::refused(invalid.message),
	};
	let (events, skipped) = if config.audit.keep_days == 0 {
		style::warn("no audit log is kept: set [audit] keep_days to keep one");
		(Vec::new(), 0)
	} else {
		match collect(config, &mut selection) {
			Ok(found) => found,
			Err(error) => {
				style::error(format_args!("reading the audit log: {error}"));
				return ExitCode::FAILURE;
			}
		}
	};
	if skipped > 0 {
		style::warn(format_args!(
			"{skipped} lines of the audit log could not be read"
		));
	}
	if json {
		return super::json_out::print(out, &Value::Array(events));
	}
	print_table(&events, out)
}

/// The events of the selection up to its limit, going on past the pages that
/// stop before the end, and the lines skipped on the way.
fn collect(config: &Config, selection: &mut Selection) -> std::io::Result<(Vec<Value>, u64)> {
	let mut events = Vec::new();
	let mut skipped = 0;
	loop {
		let page = audit_log::page(&config.data_dir, selection, |_| true)?;
		events.extend(page.events);
		skipped += page.skipped;
		match page.next {
			Some(next) if events.len() < selection.limit() => selection.go_on(&next),
			_ => break,
		}
	}
	events.truncate(selection.limit());
	Ok((events, skipped))
}

/// The time, event, key, account and domain of a stored event.
fn row(event: &Value) -> [String; 5] {
	let text = |name: &str| {
		event[name]
			.as_str()
			.unwrap_or("-")
			.chars()
			.filter(|c| !c.is_control())
			.collect::<String>()
	};
	let time = event["time"]
		.as_u64()
		.map_or_else(|| "-".to_string(), crate::clock::rfc3339_or_epoch);
	[
		time,
		text("event"),
		text("key"),
		text("account"),
		text("domain"),
	]
}

fn print_table(events: &[Value], out: &mut impl Write) -> ExitCode {
	if events.is_empty() {
		let _ = writeln!(out, "no audit events matched");
		return ExitCode::SUCCESS;
	}
	if let Some(decor) = super::term::stdout(false) {
		let mut table = Table::new(&["TIME", "EVENT", "KEY", "ACCOUNT", "DOMAIN"]);
		for event in events {
			table.push(row(event).into());
		}
		if let Err(error) = table.write(decor, out) {
			style::error(format_args!("writing table: {error}"));
			return ExitCode::FAILURE;
		}
	} else {
		for event in events {
			let _ = writeln!(out, "{}", row(event).join("\t"));
		}
	}
	let _ = writeln!(out, "{} events", events.len());
	ExitCode::SUCCESS
}
