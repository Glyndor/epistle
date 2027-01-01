//! Every removal of a stored message goes through the archive module's
//! removal, [`crate::imap::archive::remove_message`] or
//! [`crate::imap::archive::remove_folder`]. This scan refuses a direct removal
//! of a message file anywhere else in the production source.
//!
//! The scan reads the production part of each file. A file is about messages
//! when it names a message body (`MessageExt::Eml`) or a mailbox's messages
//! directory (`messages_dir(`). A line of such a file that calls
//! `remove_file`, `remove_dir_all` or `remove_dir` is a removal and fails the
//! test, unless the file is named by [`ALLOWED`], with the reason it removes
//! something else.

use std::path::{Path, PathBuf};

const REMOVALS: [&str; 3] = ["remove_file(", "remove_dir_all(", "remove_dir("];

const MESSAGE_MARKERS: [&str; 2] = ["MessageExt::Eml", "messages_dir("];

/// The files, or the folders ending in `/`, that remove a file of a message
/// directory on purpose, and why. Everything else goes through the archive.
const ALLOWED: [(&str, &str); 6] = [
	(
		"imap/archive/removal.rs",
		"the one removal of a stored message and of a folder",
	),
	(
		"imap/archive/mod.rs",
		"the archive itself: the move into it, a restore, and the purge of archived copies",
	),
	(
		"imap/mailbox/append.rs",
		"the staging file and the flags of a message that is not published yet",
	),
	(
		"storage/delivery/mod.rs",
		"the staging file of a delivery that never reached a mailbox",
	),
	(
		"directory_store/account_id/layout/aside.rs",
		"a set aside folder, removed once only mailbox state is left in it",
	),
	(
		"storage/spool/",
		"the outbound queue, which holds no mailbox messages",
	),
];

fn src() -> PathBuf {
	Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

fn is_test_path(path: &Path) -> bool {
	let name = path
		.file_name()
		.and_then(|name| name.to_str())
		.unwrap_or("");
	let in_tests = path.components().any(|part| part.as_os_str() == "tests");
	in_tests || name == "tests.rs" || name.starts_with("mod_tests") || name.contains("_tests")
}

fn collect(dir: &Path, out: &mut Vec<PathBuf>) {
	let Ok(entries) = std::fs::read_dir(dir) else {
		return;
	};
	for entry in entries.flatten() {
		let path = entry.path();
		if path.is_dir() {
			collect(&path, out);
		} else if path.extension().is_some_and(|ext| ext == "rs") && !is_test_path(&path) {
			out.push(path);
		}
	}
}

/// The production part of a file: a test module at its end is left out.
fn production(text: &str) -> &str {
	&text[..text.find("\n#[cfg(test)]\nmod ").unwrap_or(text.len())]
}

fn allowed(rel: &str) -> bool {
	ALLOWED
		.iter()
		.any(|(path, _)| rel == *path || (path.ends_with('/') && rel.starts_with(path)))
}

#[test]
fn a_direct_removal_of_a_message_file_is_refused_outside_the_archive_removal() {
	let mut files = Vec::new();
	collect(&src(), &mut files);
	let mut offenders = Vec::new();
	for path in files {
		let rel = path
			.strip_prefix(src())
			.unwrap_or(&path)
			.to_string_lossy()
			.replace('\\', "/");
		if allowed(&rel) {
			continue;
		}
		let Ok(text) = std::fs::read_to_string(&path) else {
			continue;
		};
		let production = production(&text);
		if !MESSAGE_MARKERS
			.iter()
			.any(|marker| production.contains(marker))
		{
			continue;
		}
		for line in production.lines() {
			let code = line.trim_start();
			if code.starts_with("//") {
				continue;
			}
			if REMOVALS.iter().any(|removal| code.contains(removal)) {
				offenders.push(format!("{rel}: {}", code.trim()));
			}
		}
	}
	assert!(
		offenders.is_empty(),
		"a stored message is removed outside the archive removal:\n{}",
		offenders.join("\n"),
	);
}
