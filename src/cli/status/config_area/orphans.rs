//! The orphan mailboxes finding of the `config` check: a directory under
//! `<data_dir>/accounts/` that belongs to no account.
//!
//! An account that leaves its origin without `account remove` (cut from
//! `mail.toml`, dropped from the SQL or LDAP directory) leaves its mailbox
//! behind, and a new account with the same name would read it. The check
//! lists those directories, so the operator deletes them with
//! `epistle account purge-trace` or keeps the name unused. It only warns.
//! When an origin cannot be read the list of accounts is incomplete, so the
//! check says so and names no orphan.

use std::collections::BTreeSet;
use std::path::Path;

use super::Ctx;
use super::{Item, Level};
use crate::cli::term::sanitize;
use crate::config::Config;
use crate::directory_store::trace;

/// Push the findings onto `items` and return the text for the summary, or
/// `None` when every mailbox directory belongs to an account.
pub(super) async fn check(ctx: &Ctx, config: &Config, items: &mut Vec<Item>) -> Option<String> {
	let known = match trace::known::names(config).await {
		Ok(known) => known,
		Err(error) => {
			let line = format!("orphan mailboxes not checked: {}", sanitize(&error));
			items.push(Item::new("orphan mailboxes", Level::Warn, line.clone()));
			return Some(line);
		}
	};
	let data_dir = config.data_dir.clone();
	let found = ctx
		.blocking(move || evaluate(&data_dir, &known))
		.await
		.unwrap_or_default();
	let (found, summary) = found;
	items.extend(found);
	summary
}

/// The command that deletes the trace of `name`, safe to paste into a POSIX
/// shell: the name is one quoted argument, after `--` so a leading `-` is not
/// an option, and the text is escaped for the terminal it is printed on. The
/// quoting is made from the name as it is, never from the escaped form.
pub(super) fn purge_command(name: &str) -> String {
	let quoted = name.replace('\'', "'\\''");
	sanitize(&format!("epistle account purge-trace -- '{quoted}'"))
}

/// The findings for the directories of `accounts/` under `data_dir`, given
/// the names of the accounts that exist, and the summary text.
pub(super) fn evaluate(data_dir: &Path, known: &BTreeSet<String>) -> (Vec<Item>, Option<String>) {
	let orphans = match trace::orphans(data_dir, |name| known.contains(name)) {
		Ok(orphans) => orphans,
		Err(error) => {
			let line = format!("cannot read the accounts directory: {}", error.kind());
			return (
				vec![Item::new("orphan mailboxes", Level::Warn, line.clone())],
				Some(line),
			);
		}
	};
	if orphans.is_empty() {
		return (Vec::new(), None);
	}
	let names: Vec<String> = orphans.iter().map(|name| sanitize(name)).collect();
	let items = orphans
		.iter()
		.zip(&names)
		.map(|(name, shown)| {
			let detail = format!(
				"accounts/{shown} belongs to no account; delete it with `{}`, or leave the name unused",
				purge_command(name)
			);
			Item::new("orphan mailbox", Level::Warn, detail)
		})
		.collect();
	let summary = format!(
		"{} orphan mailbox director{}: {}",
		names.len(),
		if names.len() == 1 { "y" } else { "ies" },
		names.join(", ")
	);
	(items, Some(summary))
}
