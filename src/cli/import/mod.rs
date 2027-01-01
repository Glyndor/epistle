//! `mail import`: migrate mail into an account. Reads either an mbox stream
//! from stdin (reverses `mail export`: `From ` separators split messages and
//! mboxrd quoting is undone) or a Maildir tree (`--maildir`), including nested
//! Dovecot Maildir++ folders.
//!
//! Every entry is bounded by the limit the server puts on what it receives
//! (`[server] max_message_size`): an entry that goes past it is refused,
//! named and counted, and the import carries on with the next one. Nothing
//! is read whole: the stream and the files are read in chunks, so the memory
//! an import takes does not grow with the size of the entry it refused.
//!
//! An entry the store cannot take (a full disk, a quota, a permission error)
//! is named and counted in the same way, and the import carries on. The exit
//! code is the failure when any entry was refused or failed.

mod maildir;
mod mbox;

use std::io::Write;
use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::failures::{self, Failure};
use crate::config::Config;
use crate::directory_store::account_layout::command_root;
use crate::imap::mailbox::{self, Flag};
use crate::storage::MessageCrypto;
use crate::util::fs_walk::absent;
use crate::util::path_component::AccountName;

/// How many folders of a Maildir are imported at the same time. Every folder
/// gets its own mailbox, so the folders never share a counter or a file.
const FOLDER_THREADS: usize = 4;

/// What an import did with its entries: stored, refused for their size, or
/// not stored because the store failed.
#[derive(Default)]
struct Tally {
	/// The entries stored.
	imported: u64,
	/// The entries refused for going past the limit.
	rejected: Vec<Rejected>,
	/// The entries the store could not take.
	failed: Vec<Failure>,
}

impl Tally {
	/// Add the outcome of another part of the same import.
	fn absorb(&mut self, other: Tally) {
		self.imported += other.imported;
		self.rejected.extend(other.rejected);
		self.failed.extend(other.failed);
	}
}

/// An entry the import refused, and the limit it went past.
pub(super) struct Rejected {
	/// How the entry is named: `entry 3` for an mbox, the path of the file
	/// for a Maildir message.
	pub(super) name: String,
	/// The limit the entry went past.
	pub(super) limit: usize,
}

impl Rejected {
	/// An entry of an mbox that went past the limit.
	fn entry(number: u64, limit: usize) -> Self {
		Self {
			name: format!("entry {number}"),
			limit,
		}
	}

	/// A Maildir message that went past the limit.
	fn file(path: &Path, limit: usize) -> Self {
		Self {
			name: super::staging::shown(&crate::cli::term::sanitize(&path.display().to_string())),
			limit,
		}
	}
}

/// The largest message the import accepts: `[server] max_message_size`, or
/// the SMTP session's built-in default when the operator set none. It is the
/// same limit the server applies to what it receives.
pub(super) fn limit_from_config(config: &Config) -> usize {
	match config.max_message_size.unwrap_or(0) {
		0 => crate::smtp::session::MAX_MESSAGE_SIZE,
		size => usize::try_from(size).unwrap_or(usize::MAX),
	}
}

/// Import the mbox on `reader` into `account`'s INBOX, encrypting at rest through
/// `crypto`, returning the count. The progress line on stderr rewrites once per
/// message delivered (no-op when stderr is not a terminal).
///
/// An entry over `limit` bytes is refused: it is named, counted, and the
/// import carries on with the next one.
pub(super) fn run(
	data_dir: &Path,
	account: &str,
	crypto: &MessageCrypto,
	reader: impl std::io::BufRead,
	json: bool,
	limit: usize,
	out: &mut impl Write,
) -> ExitCode {
	let Ok(parsed) = AccountName::new(account) else {
		super::style::error(format_args!("invalid account name \"{account}\""));
		return ExitCode::FAILURE;
	};
	// Once, before the first message, so a refused account is said once.
	if let Err(error) = command_root(data_dir, &parsed) {
		super::style::error(format_args!("importing: {error}"));
		return ExitCode::FAILURE;
	}
	let mut tally = Tally::default();
	let mut progress = super::style::Progress::start("importing");
	let mut stream = mbox::Stream::new(reader);
	let mut number = 0u64;
	loop {
		let entry = match mbox::next_entry(&mut stream, limit) {
			Ok(Some(entry)) => entry,
			Ok(None) => break,
			Err(error) => {
				super::style::error(format_args!("reading stdin: {error}"));
				return ExitCode::FAILURE;
			}
		};
		number += 1;
		match entry {
			mbox::Entry::Bytes(body) => match deliver(data_dir, account, crypto, &body) {
				Ok(()) => {
					tally.imported += 1;
					progress.tick(tally.imported as usize);
				}
				Err(error) => tally
					.failed
					.push(Failure::new(format!("entry {number}"), &error)),
			},
			mbox::Entry::TooBig => tally.rejected.push(Rejected::entry(number, limit)),
		}
	}
	report(tally, account, json, progress, out)
}

/// Deliver one entry's bytes to the account's INBOX. An empty entry counts
/// as delivered: there is nothing to store.
fn deliver(
	data_dir: &Path,
	account: &str,
	crypto: &MessageCrypto,
	body: &[u8],
) -> std::io::Result<()> {
	// Drop the trailing blank line separating mbox entries.
	let trimmed = body.strip_suffix(b"\r\n").unwrap_or(body);
	if trimmed.is_empty() {
		return Ok(());
	}
	mailbox::append(data_dir, account, "INBOX", &[], trimmed, crypto).map(|_| ())
}

/// Import a Maildir tree into `account`. The root maildir's `cur`/`new` go to
/// INBOX; each nested Dovecot Maildir++ folder (a `.Name` / `.Parent.Child`
/// subdirectory) maps to the IMAP mailbox `Name` / `Parent.Child` (epistle uses
/// `.` as the hierarchy separator). `tmp` is ignored.
///
/// A message over `limit` bytes is refused: it is named, counted, and the
/// rest of the folder is imported.
pub(super) fn run_maildir(
	data_dir: &Path,
	account: &str,
	crypto: &MessageCrypto,
	maildir: &Path,
	json: bool,
	limit: usize,
	out: &mut impl Write,
) -> ExitCode {
	let Ok(parsed) = AccountName::new(account) else {
		super::style::error(format_args!("invalid account name \"{account}\""));
		return ExitCode::FAILURE;
	};
	// Once, before the first message, so a refused account is said once.
	if let Err(error) = command_root(data_dir, &parsed) {
		super::style::error(format_args!("importing: {error}"));
		return ExitCode::FAILURE;
	}
	// Collect every (mailbox, folder) target: INBOX at the root plus each valid
	// Maildir++ subfolder.
	let mut targets: Vec<(String, std::path::PathBuf)> =
		vec![("INBOX".to_string(), maildir.to_path_buf())];

	let entries = match std::fs::read_dir(maildir) {
		Ok(entries) => entries,
		Err(error) => {
			super::style::error(format_args!(
				"reading {}: {error}",
				super::staging::shown(&maildir.display().to_string())
			));
			return ExitCode::FAILURE;
		}
	};
	let mut folders: Vec<std::path::PathBuf> = entries
		.flatten()
		.map(|entry| entry.path())
		.filter(|path| {
			path.is_dir()
				&& path
					.file_name()
					.and_then(|n| n.to_str())
					.is_some_and(|n| n.starts_with('.') && n != "." && n != "..")
		})
		.collect();
	folders.sort();
	let mut escaped = Tally::default();
	for folder in folders {
		if let Err(error) = check_link(&folder, maildir) {
			escaped.failed.push(failure_at(&folder, &error));
			continue;
		}
		let raw = folder.file_name().and_then(|n| n.to_str()).unwrap_or("");
		let Some(name) = maildir_folder_name(raw) else {
			super::style::warn(format_args!(
				"skipping folder \"{}\" (not a valid mailbox name)",
				crate::cli::term::sanitize(raw)
			));
			continue;
		};
		targets.push((name, folder));
	}
	// Make every mailbox, parents first, before the parallel import, so two
	// threads never create the same superior.
	for (name, _) in &targets[1..] {
		if !mailbox::exists(data_dir, account, name)
			&& let Err(error) = mailbox::create(data_dir, account, name)
			&& !mailbox::exists(data_dir, account, name)
		{
			super::style::error(format_args!("creating mailbox \"{name}\": {error}"));
			return ExitCode::FAILURE;
		}
	}

	// Import the mailboxes in parallel: every target is a distinct mailbox, so
	// their UID counters and files never overlap. A fixed number of threads
	// takes the targets in turn, however many folders there are.
	let next = AtomicUsize::new(0);
	let mut parts: Vec<(usize, Tally)> = std::thread::scope(|scope| {
		let workers: Vec<_> = (0..FOLDER_THREADS.min(targets.len()))
			.map(|_| {
				scope.spawn(|| {
					let mut done = Vec::new();
					loop {
						let index = next.fetch_add(1, Ordering::Relaxed);
						let Some((name, folder)) = targets.get(index) else {
							break;
						};
						let part = import_folder(data_dir, account, name, folder, crypto, limit);
						done.push((index, part));
					}
					done
				})
			})
			.collect();
		workers
			.into_iter()
			.flat_map(|worker| worker.join().unwrap())
			.collect()
	});
	parts.sort_by_key(|(index, _)| *index);

	let mut tally = Tally::default();
	for (_, part) in parts {
		tally.absorb(part);
	}
	tally.absorb(escaped);
	let mut progress = super::style::Progress::start("importing");
	progress.tick(tally.imported as usize);
	report(tally, account, json, progress, out)
}

/// The mailbox a Maildir++ folder directory (`.Work.Project`) holds. `.` is
/// the Maildir++ hierarchy delimiter, so `.Work.Project` is `Work/Project`;
/// a name that is no valid hierarchy that way (`.Projects..2024`) keeps its
/// dots as one flat name when that is valid.
fn maildir_folder_name(raw: &str) -> Option<String> {
	let flat = raw.strip_prefix('.')?;
	let nested = flat.replace('.', "/");
	if mailbox::valid_name(&nested) {
		Some(nested)
	} else {
		mailbox::valid_name(flat).then(|| flat.to_string())
	}
}

/// Append every message in a Maildir folder's `cur` and `new` to `mailbox`,
/// carrying over the Maildir info flags. A message over the limit is refused,
/// and one that cannot be read or stored is a failure: the rest of the folder
/// is imported either way.
fn import_folder(
	data_dir: &Path,
	account: &str,
	mailbox: &str,
	folder: &Path,
	crypto: &MessageCrypto,
	limit: usize,
) -> Tally {
	let mut tally = Tally::default();
	for sub in ["cur", "new"] {
		let dir = folder.join(sub);
		let entries = match std::fs::read_dir(&dir) {
			Ok(entries) => entries,
			Err(error) if absent(&dir, &error) => continue,
			Err(error) => {
				tally.failed.push(failure_at(&dir, &error));
				continue;
			}
		};
		// A `cur` or `new` that is a link out of the Maildir is not read.
		if let Err(error) = check_link(&dir, folder) {
			tally.failed.push(failure_at(&dir, &error));
			continue;
		}
		for entry in entries {
			let entry = match entry {
				Ok(entry) => entry,
				Err(error) => {
					tally.failed.push(failure_at(&dir, &error));
					continue;
				}
			};
			let path = entry.path();
			// A link is followed only while it stays inside the Maildir. One that
			// leads out is named as a failure, and its target is not read.
			if let Err(error) = check_link(&path, folder) {
				tally.failed.push(failure_at(&path, &error));
				continue;
			}
			// The metadata follows a link, so a link that points nowhere is a
			// failure here, not an entry that is simply not a file.
			let metadata = match std::fs::metadata(&path) {
				Ok(metadata) => metadata,
				Err(error) => {
					tally.failed.push(failure_at(&path, &error));
					continue;
				}
			};
			if !metadata.is_file() {
				continue;
			}
			let data = match maildir::read_message(&path, limit) {
				Ok(data) => data,
				Err(maildir::ReadError::TooBig) => {
					tally.rejected.push(Rejected::file(&path, limit));
					continue;
				}
				Err(maildir::ReadError::Io(error)) => {
					tally.failed.push(failure_at(&path, &error));
					continue;
				}
			};
			let flags = maildir_flags(&entry.file_name().to_string_lossy());
			match mailbox::append(data_dir, account, mailbox, &flags, &data, crypto) {
				Ok(_) => tally.imported += 1,
				Err(error) => tally.failed.push(failure_at(&path, &error)),
			}
		}
	}
	tally
}

/// Check the entry at `path` of a Maildir whose root is `root`. A link is
/// followed only when it resolves inside `root`: one that leads out, or that
/// points nowhere, is an error. Anything else is accepted.
fn check_link(path: &Path, root: &Path) -> std::io::Result<()> {
	if !std::fs::symlink_metadata(path)?.file_type().is_symlink() {
		return Ok(());
	}
	let target = std::fs::canonicalize(path)?;
	if target.starts_with(std::fs::canonicalize(root)?) {
		return Ok(());
	}
	Err(std::io::Error::other(
		"the link leads outside its Maildir, so it is not followed",
	))
}

/// The failure of the file or folder at `path`, named as the output shows it.
/// The path comes from the Maildir, so its control characters are escaped.
fn failure_at(path: &Path, error: &std::io::Error) -> Failure {
	Failure::new(
		super::staging::shown(&crate::cli::term::sanitize(&path.display().to_string())),
		error,
	)
}

/// Map Maildir info flags (`<base>:2,<flags>`) to IMAP flags. Messages in `new`
/// (no info suffix) carry none, i.e. unseen.
fn maildir_flags(filename: &str) -> Vec<Flag> {
	let Some((_, info)) = filename.split_once(":2,") else {
		return Vec::new();
	};
	let mut flags = Vec::new();
	for marker in info.chars() {
		let flag = match marker {
			'S' => Flag::Seen,
			'R' => Flag::Answered,
			'F' => Flag::Flagged,
			'T' => Flag::Deleted,
			'D' => Flag::Draft,
			_ => continue,
		};
		flags.push(flag);
	}
	flags
}

/// Report the outcome of an import: the summary on stderr, the entries it
/// refused and the ones it could not store, and the JSON result on stdout.
///
/// The exit code is the failure when an entry was refused or failed: the
/// import finished, with errors.
fn report(
	tally: Tally,
	account: &str,
	json: bool,
	progress: super::style::Progress,
	out: &mut impl Write,
) -> ExitCode {
	progress.finish(&summary(tally.imported, tally.rejected.len(), account));
	for entry in &tally.rejected {
		super::style::warn(refusal(entry));
	}
	failures::print("import", &tally.failed);
	let code = imported_json(out, json, account, &tally);
	if code != ExitCode::SUCCESS {
		return code;
	}
	if tally.rejected.is_empty() && tally.failed.is_empty() {
		ExitCode::SUCCESS
	} else {
		ExitCode::FAILURE
	}
}

/// The line that names an entry the import refused.
fn refusal(entry: &Rejected) -> String {
	format!(
		"{} is over the message size limit ({} bytes); it was not imported",
		entry.name, entry.limit
	)
}

/// The line printed once the import finished.
fn summary(imported: u64, rejected: usize, account: &str) -> String {
	if rejected == 0 {
		format!("imported {imported} messages into {account}")
	} else {
		format!(
			"imported {imported} messages into {account}, {rejected} over the message size limit"
		)
	}
}

/// With `json`, the result of an import: `{"result": "saved", "action":
/// "import", "account", "imported"}` on stdout, plus the entries the import
/// refused and the ones it could not store (the first of each named). The
/// count is on stderr too, through the progress line.
fn imported_json(out: &mut impl Write, json: bool, account: &str, tally: &Tally) -> ExitCode {
	if !json {
		return ExitCode::SUCCESS;
	}
	let result = serde_json::json!({
		"result": if tally.imported > 0 { "saved" } else { "unchanged" },
		"action": "import", "account": account, "imported": tally.imported,
		"rejected": tally.rejected.len(),
		"rejected_entries": tally.rejected
			.iter()
			.map(|entry| serde_json::json!({
				"name": entry.name, "limit": entry.limit,
			}))
			.collect::<Vec<_>>(),
		"failed": tally.failed.len(),
		"failed_entries": failures::json(&tally.failed),
	});
	super::json_out::print(out, &result)
}

#[cfg(test)]
mod tests;
