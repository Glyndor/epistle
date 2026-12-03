//! `epistle account allow-from|allow-to|deny-from|deny-to` and
//! `epistle account rules clear`: who may write to an account and to whom it
//! may write (see [`crate::address_rules`]).
//!
//! A list command adds the entries it is given, or with `--remove` takes them
//! off. `--dry-run` prints the lists the command would leave and writes
//! nothing. The lists live in `accounts.toml`, so only a dynamic account has
//! them.

use std::process::ExitCode;

use clap::{Args, Subcommand};
use serde_json::{Value, json};

use crate::address_rules::{AddressRules, RuleList};
use crate::cli::json_out::{Reload, Report};
use crate::cli::style;
use crate::directory_store::{AccountStore, StoreError};

/// The arguments of the four list commands.
#[derive(Debug, Args)]
pub struct EntriesArgs {
	/// The account login name.
	#[arg(value_name = "NAME", value_parser = crate::cli::account::name::parse)]
	pub name: String,
	/// Addresses (`user@example.com`), domains (`example.com`, that domain only)
	/// or subdomains (`*.example.com`).
	#[arg(value_name = "ADDR|DOMAIN", required = true, num_args = 1..)]
	pub entries: Vec<String>,
	/// Take the entries off the list instead of adding them.
	#[arg(long)]
	pub remove: bool,
	/// Print the lists the command would leave and write nothing.
	#[arg(long)]
	pub dry_run: bool,
}

/// The `epistle account rules` actions.
#[derive(Debug, Args)]
pub struct RulesArgs {
	/// What to do with the rules.
	#[command(subcommand)]
	pub action: RulesSubcommand,
}

/// What `epistle account rules` does.
#[derive(Debug, Subcommand)]
pub enum RulesSubcommand {
	/// Empty the lists of an account: all four, or the one given by `--list`.
	Clear {
		/// The account login name.
		#[arg(value_name = "NAME", value_parser = crate::cli::account::name::parse)]
		name: String,
		/// Only this list: `allow-from`, `allow-to`, `deny-from` or `deny-to`.
		#[arg(long, value_name = "LIST", value_parser = parse_list)]
		list: Option<RuleList>,
		/// Print the lists the command would leave and write nothing.
		#[arg(long)]
		dry_run: bool,
	},
}

/// Read the name of a list as the command line spells it.
pub(crate) fn parse_list(text: &str) -> Result<RuleList, String> {
	RuleList::parse(text).ok_or_else(|| {
		format!("expected `allow-from`, `allow-to`, `deny-from` or `deny-to`, got {text:?}")
	})
}

/// The lists as JSON: all four, each an array of entries.
pub(crate) fn rules_json(rules: &AddressRules) -> Value {
	json!({
		"allow_from": rules.allow_from,
		"allow_to": rules.allow_to,
		"deny_from": rules.deny_from,
		"deny_to": rules.deny_to,
	})
}

/// The lines `account show` prints for an account that has rules: one per
/// list, `(none)` for an empty one. Nothing is printed for an account
/// without rules, so its output stays what it was.
pub(super) fn show_lines(rules: &AddressRules, out: &mut impl std::io::Write) {
	if rules.is_empty() {
		return;
	}
	for list in RuleList::ALL {
		let _ = writeln!(out, "{}: {}", list.key(), joined(rules.list(list)));
	}
}

/// The entries of one list on one line.
fn joined(entries: &[String]) -> String {
	if entries.is_empty() {
		"(none)".to_string()
	} else {
		entries.join(",")
	}
}

/// What a command does to the rules read under the lock.
enum Change<'a> {
	Add(RuleList, &'a [String]),
	Remove(RuleList, &'a [String]),
	Clear(Option<RuleList>),
}

impl Change<'_> {
	fn action(&self) -> String {
		match self {
			Change::Add(list, _) | Change::Remove(list, _) => list.flag().to_string(),
			Change::Clear(_) => "rules clear".to_string(),
		}
	}

	fn apply(&self, rules: &mut AddressRules) -> Result<(), StoreError> {
		let invalid = |error: crate::antispam::sender_lists::EntryError| {
			StoreError::Invalid(error.to_string())
		};
		match self {
			Change::Add(list, entries) => rules.add(*list, entries).map(drop).map_err(invalid),
			Change::Remove(list, entries) => {
				rules.remove(*list, entries).map(drop).map_err(invalid)
			}
			Change::Clear(Some(list)) => {
				rules.clear(*list);
				Ok(())
			}
			Change::Clear(None) => {
				rules.clear_all();
				Ok(())
			}
		}
	}
}

/// `epistle account allow-from|allow-to|deny-from|deny-to NAME ENTRY...`.
pub(super) fn edit_list(
	store: &AccountStore,
	list: RuleList,
	args: &EntriesArgs,
	out: &mut dyn std::io::Write,
	json: bool,
) -> ExitCode {
	let change = if args.remove {
		Change::Remove(list, &args.entries)
	} else {
		Change::Add(list, &args.entries)
	};
	run(store, &args.name, &change, args.dry_run, out, json)
}

/// `epistle account rules clear NAME [--list LIST]`.
pub(super) fn clear(
	store: &AccountStore,
	action: RulesSubcommand,
	out: &mut dyn std::io::Write,
	json: bool,
) -> ExitCode {
	let RulesSubcommand::Clear {
		name,
		list,
		dry_run,
	} = action;
	run(store, &name, &Change::Clear(list), dry_run, out, json)
}

fn run(
	store: &AccountStore,
	name: &str,
	change: &Change<'_>,
	dry_run: bool,
	out: &mut dyn std::io::Write,
	json: bool,
) -> ExitCode {
	let Some(before) = store.rules(name) else {
		return crate::cli::exit::refused(format_args!(
			"account {name}: only a dynamic account has rules"
		));
	};
	if let Err(why) = before.validate() {
		style::warn_to(
			&mut style::stderr(),
			format_args!(
				"account {name}: the lists hold an entry that does not parse ({why}); the list \
				 refuses everybody until it is fixed"
			),
		);
	}
	let action = change.action();
	if dry_run {
		// A preview of what the command would leave, from the lists as they
		// are now; nothing is written.
		let mut would_be = before.clone();
		if let Err(error) = change.apply(&mut would_be) {
			return super::handle_error(name, error);
		}
		let fields = json!({ "account": name, "rules": rules_json(&would_be) });
		let mut report = Report::new(out, json);
		report.line(format_args!("account {name}: would leave"));
		print_lists(&mut report, &would_be);
		let mut object = crate::cli::json_out::change_object(&action, false, fields, None);
		object["result"] = "dry-run".into();
		object["would_change"] = (before != would_be).into();
		return report.object(object);
	}
	// The change is applied to the lists read under the lock of the file, and
	// what is reported is what that read and the write found, not the lists as
	// they were a moment before, which another command may have changed.
	let (before, after) = match store.edit_rules(name, |rules| change.apply(rules)) {
		Ok(pair) => pair,
		Err(error) => return super::handle_error(name, error),
	};
	let fields = json!({ "account": name, "rules": rules_json(&after) });
	let mut report = Report::new(out, json);
	if before == after {
		report.line(format_args!("account {name}: nothing to change"));
		print_lists(&mut report, &after);
		return report.change(&action, false, fields, Some(Reload::None));
	}
	print_lists(&mut report, &after);
	let reload = Reload::from(super::reload::wait(
		store.store_path(),
		&mut style::stderr(),
	));
	report.change(&action, true, fields, Some(reload))
}

fn print_lists(report: &mut Report<'_>, rules: &AddressRules) {
	for list in RuleList::ALL {
		report.line(format_args!("{}: {}", list.key(), joined(rules.list(list))));
	}
}

#[cfg(test)]
mod tests;
