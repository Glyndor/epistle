//! `mail export`: dump an account's mailboxes to mbox on stdout, for backup
//! and migration. Uses the `mboxrd` quoting (lines beginning with `From ` and
//! any run of `>`+`From ` are prefixed with `>`), so the stream round-trips.
//!
//! A message or a mailbox that cannot be read or decrypted is named and
//! counted, the export carries on with the rest, and the exit code is the
//! failure. So is a folders directory that cannot be read, and a link among
//! the folders, which is not followed. Only a message that is gone (expunged
//! while the export runs) is left out silently.

use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use super::failures::{self, Failure};
use crate::imap::mailbox::{self, Flag, MessageRef, Snapshot};
use crate::storage::MessageCrypto;
use crate::util::fs_walk::absent;

/// The line printed once an export finished.
pub(super) fn exported_summary(count: u64) -> String {
	format!("exported {count} messages")
}

/// Write every message in `account`'s mailboxes to `out` as one mbox stream,
/// decoding any at-rest encryption through `crypto`.
pub(super) fn run(
	data_dir: &Path,
	account: &str,
	crypto: &MessageCrypto,
	out: &mut impl Write,
) -> ExitCode {
	let _warnings = crate::util::fs_walk::warning_scope();
	let mut count = 0u64;
	let mut failed: Vec<Failure> = Vec::new();
	for name in mailboxes(data_dir, account, &mut failed) {
		let snapshot = match Snapshot::open(data_dir, account, &name, crypto) {
			Ok(snapshot) => snapshot,
			Err(error) => {
				failed.push(Failure::new(format!("mailbox {name}"), &error));
				continue;
			}
		};
		for message in snapshot.messages() {
			let data = match snapshot.read(message) {
				Ok(data) => data,
				Err(error) if gone(&snapshot, message, &error) => continue,
				Err(error) => {
					failed.push(message_failure(&name, message, &error));
					continue;
				}
			};
			if write_entry(out, &name, &data).is_err() {
				super::style::error("writing mbox stream");
				return ExitCode::FAILURE;
			}
			count += 1;
		}
	}
	if out.flush().is_err() {
		return ExitCode::FAILURE;
	}
	super::term::live::quiet(|| eprintln!("{}", exported_summary(count)));
	finish(&failed)
}

/// Whether reading `message` failed because it is gone: it was expunged after
/// the snapshot was taken. Any other failure to read it is a failure.
fn gone(snapshot: &Snapshot, message: &MessageRef, error: &std::io::Error) -> bool {
	snapshot
		.message_path(message)
		.is_ok_and(|path| absent(&path, error))
}

/// The failure of `message` in the mailbox `name`.
fn message_failure(name: &str, message: &MessageRef, error: &std::io::Error) -> Failure {
	Failure::new(format!("message {} in {name}", message.id()), error)
}

/// The mailboxes of `account` to export. A folders directory that cannot be
/// read is added to `failed`, and so is each link in it: a link is not
/// followed, so the mail behind it would otherwise be left out unnamed.
fn mailboxes(data_dir: &Path, account: &str, failed: &mut Vec<Failure>) -> Vec<String> {
	let listing = mailbox::list_checked(data_dir, account);
	if let Some(error) = &listing.error {
		failed.push(Failure::new(format!("folders of {account}"), error));
	}
	for link in &listing.links {
		failed.push(Failure {
			name: format!(
				"folder {}",
				super::staging::shown(&link.display().to_string())
			),
			reason: "a link is not followed".to_string(),
		});
	}
	listing.names
}

/// Name what the export could not read on stderr, and exit with a failure
/// when there is any.
fn finish(failed: &[Failure]) -> ExitCode {
	failures::print("export", failed);
	if failed.is_empty() {
		ExitCode::SUCCESS
	} else {
		ExitCode::FAILURE
	}
}

/// Export `account`'s mailboxes to a Maildir tree under `dir`: INBOX to the
/// root `cur/`, each other mailbox to a Dovecot Maildir++ `.Name/cur/`
/// subdirectory, a subfolder as `.Parent.Name/cur/` (the inverse of the
/// Maildir import). A `.` inside a level is read back by the import as a
/// level of its own, which Maildir++ cannot tell apart. IMAP flags are carried in
/// the Maildir `:2,<info>` filename suffix.
pub(super) fn run_maildir(
	data_dir: &Path,
	account: &str,
	crypto: &MessageCrypto,
	dir: &Path,
) -> ExitCode {
	let _warnings = crate::util::fs_walk::warning_scope();
	let mut count = 0u64;
	let mut failed: Vec<Failure> = Vec::new();
	for name in mailboxes(data_dir, account, &mut failed) {
		// Maildir++ writes the hierarchy with `.`: `Work/Project` is
		// `.Work.Project`, one directory like every other folder.
		let folder = if name.eq_ignore_ascii_case("INBOX") {
			dir.to_path_buf()
		} else {
			dir.join(format!(".{}", name.replace('/', ".")))
		};
		let cur = folder.join("cur");
		if private_dirs(&cur).is_err() {
			super::style::error(format_args!(
				"creating {}",
				super::staging::shown(&cur.display().to_string())
			));
			return ExitCode::FAILURE;
		}
		let snapshot = match Snapshot::open(data_dir, account, &name, crypto) {
			Ok(snapshot) => snapshot,
			Err(error) => {
				failed.push(Failure::new(format!("mailbox {name}"), &error));
				continue;
			}
		};
		for message in snapshot.messages() {
			let data = match snapshot.read(message) {
				Ok(data) => data,
				Err(error) if gone(&snapshot, message, &error) => continue,
				Err(error) => {
					failed.push(message_failure(&name, message, &error));
					continue;
				}
			};
			let filename = format!("{}:2,{}", message.id(), maildir_flags(&message.flags));
			if write_private(&cur.join(filename), &data).is_err() {
				super::style::error(format_args!(
					"writing message to {}",
					super::staging::shown(&cur.display().to_string())
				));
				return ExitCode::FAILURE;
			}
			count += 1;
		}
	}
	super::term::live::quiet(|| eprintln!("{}", exported_summary(count)));
	finish(&failed)
}

/// The Maildir info flags (`:2,` suffix) for a message's IMAP flags, in the
/// canonical alphabetical order (RFC-less Maildir convention).
fn maildir_flags(flags: &[Flag]) -> String {
	let mut info = String::new();
	for (flag, ch) in [
		(Flag::Draft, 'D'),
		(Flag::Flagged, 'F'),
		(Flag::Answered, 'R'),
		(Flag::Seen, 'S'),
		(Flag::Deleted, 'T'),
	] {
		if flags.contains(&flag) {
			info.push(ch);
		}
	}
	info
}

/// One mbox entry: a `From ` separator, an `X-Mailbox` header, then the quoted
/// message body and a trailing blank line.
pub(super) fn write_entry(out: &mut impl Write, mailbox: &str, data: &[u8]) -> std::io::Result<()> {
	out.write_all(b"From MAILER-DAEMON@localhost\r\n")?;
	out.write_all(format!("X-Mailbox: {mailbox}\r\n").as_bytes())?;
	for line in split_lines(data) {
		if needs_quote(line) {
			out.write_all(b">")?;
		}
		out.write_all(line)?;
		out.write_all(b"\r\n")?;
	}
	out.write_all(b"\r\n")
}

/// Split on LF, dropping a trailing CR so we can re-emit canonical CRLF.
fn split_lines(data: &[u8]) -> impl Iterator<Item = &[u8]> {
	data.split(|&b| b == b'\n')
		.map(|line| line.strip_suffix(b"\r").unwrap_or(line))
}

/// mboxrd quoting: a line that is `From ` or `>*From ` must be `>`-prefixed.
fn needs_quote(line: &[u8]) -> bool {
	let stripped = line.iter().position(|&b| b != b'>').unwrap_or(line.len());
	line[stripped..].starts_with(b"From ")
}

/// `path` and the directories above it that do not exist yet, owner only: the
/// export holds decrypted mail, so it is not given more access than the store
/// it came from.
fn private_dirs(path: &Path) -> std::io::Result<()> {
	use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
	std::fs::DirBuilder::new()
		.recursive(true)
		.mode(0o700)
		.create(path)?;
	// The mode above only applies to what was created: a directory left by an
	// earlier export keeps its own, so it is set here as well.
	std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
}

/// Write `data` to `path` readable by the owner only.
fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
	use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
	let mut file = std::fs::OpenOptions::new()
		.write(true)
		.create(true)
		.truncate(true)
		.mode(0o600)
		.open(path)?;
	// Same as for the directories: a file that was already there keeps its mode
	// through `open`, so it is set on the handle before the mail is written.
	file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
	file.write_all(data)
}

#[cfg(test)]
mod tests;
