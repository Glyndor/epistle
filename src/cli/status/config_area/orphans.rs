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
use crate::directory_store::{account_layout, trace};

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

/// Push a failure for each account the server refuses because its folder link
/// leads to the folder of another identifier, and return the text for the
/// summary, or `None` when there is none.
pub(super) fn links(data_dir: &Path, items: &mut Vec<Item>) -> Option<String> {
	let names = match account_layout::misled(data_dir) {
		Ok(names) => names,
		Err(error) => {
			let mut line = format!("account folder links not checked: {}", error.kind());
			if error.kind() == std::io::ErrorKind::InvalidData {
				line = format!("{line}. {}", sanitize(&account_layout::repair(data_dir)));
			}
			items.push(Item::new("account link", Level::Warn, line.clone()));
			return Some(line);
		}
	};
	let (stranded, unchecked) = match account_layout::stranded(data_dir) {
		Ok(stranded) => (stranded, None),
		Err(error) => {
			let mut line = format!("account folders not checked: {}", error.kind());
			if error.kind() == std::io::ErrorKind::InvalidData {
				line = format!("{line}. {}", sanitize(&account_layout::repair(data_dir)));
			}
			items.push(Item::new("account folder", Level::Warn, line.clone()));
			(Vec::new(), Some(line))
		}
	};
	items.extend(stranded.iter().map(|found| {
		let detail = format!("{}: {}", sanitize(&found.name), sanitize(&found.report()));
		let mut item = Item::new("account folder", Level::Fail, detail);
		item.folders = Some(found.folders.clone());
		item
	}));
	let names: Vec<String> = names
		.into_iter()
		.filter(|name| !stranded.iter().any(|found| &found.name == name))
		.collect();
	if names.is_empty() {
		let held: Vec<String> = stranded.iter().map(|found| sanitize(&found.name)).collect();
		return (!held.is_empty())
			.then(|| format!("account folder to repair: {}", held.join(", ")))
			.or(unchecked);
	}
	let names: Vec<String> = names.iter().map(|name| sanitize(name)).collect();
	items.extend(names.iter().map(|name| {
		let detail = format!(
			"accounts/{name} leads to the folder of another identifier, so the server refuses the account; make accounts/by-id listable by the server and restart `epistle serve` with the data directory to itself"
		);
		Item::new("account link", Level::Fail, detail)
	}));
	let refused = format!("account refused: {}", names.join(", "));
	Some(match unchecked {
		Some(line) => format!("{refused}; {line}"),
		None => refused,
	})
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
