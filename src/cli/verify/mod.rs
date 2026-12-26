//! `mail verify`: check on-disk data integrity before an upgrade. Walks every
//! account's mailbox directories and reports any unreadable, malformed, or
//! orphaned files without modifying anything. Exits non-zero if problems exist.

use std::path::Path;
use std::process::ExitCode;

use crate::imap::mailbox::{self, Flag};
use crate::storage::MessageCrypto;
use crate::util::fs_walk::absent;
use crate::util::path_component::{AccountName, folders_dir};

/// Run the integrity check over `data_dir`, writing a report to `out`. Message
/// files are decoded through `crypto` so an encrypted store validates against the
/// plaintext, not the envelope.
pub(super) fn run(
	data_dir: &Path,
	crypto: &MessageCrypto,
	json: bool,
	out: &mut impl std::io::Write,
) -> ExitCode {
	let _warnings = crate::util::fs_walk::warning_scope();
	let accounts_dir = data_dir.join("accounts");
	let mut problems: Vec<String> = Vec::new();
	let mut account_names: Vec<String> =
		match crate::util::fs_walk::rooted::read_dir(data_dir, &accounts_dir) {
			Ok(entries) => entries
				.flatten()
				.filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
				.filter_map(|entry| entry.file_name().into_string().ok())
				.collect(),
			Err(error) if absent(&accounts_dir, &error) => {
				if json {
					let result =
						serde_json::json!({ "accounts": 0, "messages": 0, "problems": [] });
					return super::json_out::print(out, &result);
				}
				let _ = writeln!(out, "no accounts directory at {}", accounts_dir.display());
				return ExitCode::SUCCESS;
			}
			Err(error) => {
				problems.push(format!("{}: unreadable ({error})", accounts_dir.display()));
				Vec::new()
			}
		};
	account_names.sort();

	let mut accounts = 0u64;
	let mut messages = 0u64;
	for account in &account_names {
		accounts += 1;
		for mailbox_name in mailbox_names(data_dir, account, &mut problems) {
			let Some(dir) = mailbox::mailbox_dir(data_dir, account, &mailbox_name) else {
				problems.push(format!("{account}/{mailbox_name}: cannot be opened"));
				continue;
			};
			check_mailbox(
				data_dir,
				&dir,
				account,
				&mailbox_name,
				crypto,
				&mut messages,
				&mut problems,
			);
		}
	}

	if json {
		let result =
			serde_json::json!({ "accounts": accounts, "messages": messages, "problems": problems });
		if super::json_out::print(out, &result) != ExitCode::SUCCESS {
			return ExitCode::FAILURE;
		}
	} else {
		for problem in &problems {
			let _ = writeln!(out, "problem: {problem}");
		}
		let _ = writeln!(
			out,
			"checked {accounts} accounts, {messages} messages: {} problems",
			problems.len()
		);
	}
	if problems.is_empty() {
		ExitCode::SUCCESS
	} else {
		ExitCode::FAILURE
	}
}

/// The mailboxes of `account` to check: INBOX and every folder. A folders
/// directory that cannot be read is a problem, and only INBOX is checked then.
fn mailbox_names(data_dir: &Path, account: &str, problems: &mut Vec<String>) -> Vec<String> {
	let Ok(name) = AccountName::new(account) else {
		return mailbox::list(data_dir, account);
	};
	match folders_readable(data_dir, &name) {
		Ok(()) => mailbox::list(data_dir, account),
		Err(error) => {
			problems.push(format!("{account}/folders: unreadable ({error})"));
			vec!["INBOX".to_string()]
		}
	}
}

/// Whether the folders directory of `account` can be listed. One that does
/// not exist is fine: the account has no folders.
fn folders_readable(data_dir: &Path, account: &AccountName<'_>) -> std::io::Result<()> {
	let folders = folders_dir(account, data_dir)?;
	match crate::util::fs_walk::rooted::read_dir(data_dir, &folders) {
		Err(error) if !absent(&folders, &error) => Err(error),
		_ => Ok(()),
	}
}

/// Validate every `.eml` and `.flags` file in one mailbox directory.
fn check_mailbox(
	data_dir: &Path,
	dir: &Path,
	account: &str,
	mailbox: &str,
	crypto: &MessageCrypto,
	messages: &mut u64,
	problems: &mut Vec<String>,
) {
	let entries = match crate::util::fs_walk::rooted::read_dir(data_dir, dir) {
		Ok(entries) => entries,
		Err(error) => {
			if !absent(dir, &error) {
				problems.push(format!("{account}/{mailbox}: unreadable ({error})"));
			}
			return;
		}
	};
	let mut ids = std::collections::HashSet::new();
	let mut flag_files = Vec::new();
	for entry in entries.flatten() {
		if !entry.file_type().is_ok_and(|kind| kind.is_file()) {
			continue;
		}
		let path = entry.path();
		let name = entry.file_name().to_string_lossy().into_owned();
		let here = format!("{account}/{mailbox}/{name}");
		if let Some(stem) = name.strip_suffix(".eml") {
			if uuid::Uuid::parse_str(stem).is_err() {
				problems.push(format!("{here}: filename is not a UUID"));
				continue;
			}
			ids.insert(stem.to_string());
			*messages += 1;
			match crate::util::fs_walk::rooted::read(data_dir, &path)
				.and_then(|stored| crypto.decode(&stored))
			{
				Ok(data) if data.is_empty() => problems.push(format!("{here}: empty message")),
				Ok(data) if !has_header_separator(&data) => {
					problems.push(format!("{here}: no header/body separator"));
				}
				Ok(_) => {}
				Err(error) => problems.push(format!("{here}: unreadable ({error})")),
			}
		} else if let Some(stem) = name.strip_suffix(".flags") {
			flag_files.push((stem.to_string(), path, here));
		}
	}
	// Flags must parse and reference an existing message in the same mailbox.
	for (stem, path, here) in flag_files {
		if !ids.contains(&stem) {
			problems.push(format!("{here}: orphaned flags (no matching message)"));
			continue;
		}
		match crate::util::fs_walk::rooted::read(data_dir, &path) {
			Ok(bytes) => {
				if serde_json::from_slice::<Vec<Flag>>(&bytes).is_err() {
					problems.push(format!("{here}: malformed flags file"));
				}
			}
			Err(error) => problems.push(format!("{here}: unreadable flags ({error})")),
		}
	}
}

/// Whether the message has a header/body separator (a blank line). Accepts both
/// CRLF and bare-LF forms defensively.
fn has_header_separator(data: &[u8]) -> bool {
	data.windows(4).any(|w| w == b"\r\n\r\n") || data.windows(2).any(|w| w == b"\n\n")
}

#[cfg(test)]
mod tests;

pub(super) mod dns;
pub(super) mod usage;
