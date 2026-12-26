//! What the removal of an account clears is a list written by hand. This test
//! keeps the list honest in two ways, and says what it does not do.
//!
//! **Every store the scan can see is classified.** The scan reads the
//! production source and finds each string literal that names a JSON or TOML
//! file (`"oauth_refresh.json"`), in a constant, in a `join` or anywhere else
//! on a line that is not a comment. The literal and the folder of `src/` it is
//! found in (`api/oauth`) must be named by an entry of [`CLEARED`], where the
//! removal clears the account's records, or of [`KEPT`], which holds nothing
//! that belongs to one account, with the reason. A literal found in a folder
//! no entry names fails, so another module that happens to write a
//! `policy.json` of its own is not taken for the one already classified, and a
//! new store is not left out.
//!
//! **Every cleared store has a test that exercises it.** Each entry of
//! [`CLEARED`] names a test, by file and function, that seeds the account's
//! records and another account's, runs the removal and looks at both. This
//! test checks that the function is still there.
//!
//! What the scan does not see: a file named by a computed string
//! (`format!("{name}.json")`), a store that is a directory (`correspondents/`,
//! `undo/`), and state in memory. Those are listed in [`CLEARED`] with no
//! file, for the reader and for the proof, and only the proof keeps them
//! honest. Nothing here shows that the removal calls a cleaner: that is what
//! the test named by each entry does, by looking at what is left.

use std::path::{Path, PathBuf};

mod classified;
use classified::{CLEARED, KEPT};

fn src() -> PathBuf {
	Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

fn is_test_file(path: &Path) -> bool {
	let name = path
		.file_name()
		.and_then(|name| name.to_str())
		.unwrap_or("");
	name == "tests.rs" || name.starts_with("mod_tests") || name.contains("_tests")
}

/// The JSON and TOML file names a source text names in a literal on a line
/// that is not a comment, production code only: a test module at the end of
/// the file is left out. A name with a `/` in it is a path, not a store.
fn store_literals_in(text: &str) -> Vec<String> {
	let production = &text[..text.find("\n#[cfg(test)]\nmod ").unwrap_or(text.len())];
	let mut names = Vec::new();
	for line in production.lines() {
		if line.trim_start().starts_with("//") {
			continue;
		}
		let mut parts = line.split('"');
		parts.next();
		for literal in parts.step_by(2) {
			let stem = [".jsonl", ".json", ".toml"]
				.iter()
				.find_map(|extension| literal.strip_suffix(extension));
			let plain = literal
				.bytes()
				.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'));
			if plain && stem.is_some_and(|stem| !stem.is_empty()) {
				names.push(literal.to_string());
			}
		}
	}
	names
}

/// The folder of `src/` that `path` is in, two levels deep at most:
/// `api/oauth/refresh.rs` is `api/oauth`, `evidence/anchor.rs` is `evidence`.
fn module_of(path: &Path) -> String {
	let relative = path.strip_prefix(src()).unwrap_or(path);
	let parts: Vec<_> = relative
		.iter()
		.map(|part| part.to_string_lossy().into_owned())
		.collect();
	if parts.len() > 2 {
		format!("{}/{}", parts[0], parts[1])
	} else {
		parts[0].clone()
	}
}

fn walk(dir: &Path, found: &mut Vec<(String, String)>) {
	for entry in std::fs::read_dir(dir).expect("read a source folder") {
		let path = entry.expect("entry").path();
		if path.is_dir() {
			let name = path.file_name().and_then(|name| name.to_str());
			if matches!(name, Some("tests" | "test_support")) {
				continue;
			}
			walk(&path, found);
		} else if path.extension().is_some_and(|extension| extension == "rs")
			&& !is_test_file(&path)
		{
			let text = std::fs::read_to_string(&path).expect("read a source file");
			for literal in store_literals_in(&text) {
				found.push((module_of(&path), literal));
			}
		}
	}
}

fn named(module: &str, literal: &str) -> bool {
	let in_cleared = CLEARED
		.iter()
		.any(|entry| entry.store == literal && entry.modules.contains(&module));
	let in_kept = KEPT
		.iter()
		.any(|entry| entry.file == literal && entry.modules.contains(&module));
	in_cleared || in_kept
}

#[test]
fn every_store_file_the_scan_sees_is_cleared_by_the_removal_or_kept_with_a_reason() {
	let mut found = Vec::new();
	walk(&src(), &mut found);
	assert!(
		found.len() >= 60,
		"the scan found {} names, far fewer than the repository holds",
		found.len()
	);
	let mut unclassified: Vec<String> = found
		.into_iter()
		// `storage/owner` lists the server's file names to give them to the
		// service user; it stores nothing.
		.filter(|(module, literal)| !module.starts_with("storage/owner") && !named(module, literal))
		.map(|(module, literal)| format!("{literal} in src/{module}"))
		.collect();
	unclassified.sort();
	unclassified.dedup();
	assert!(
		unclassified.is_empty(),
		"a file of the data directory is named where no entry of CLEARED or KEPT in this test \
		 names it. If it holds records that belong to an account (keyed by its name, its \
		 addresses or its identifier), clear them in `remove_account_on`, test that, and add it \
		 to CLEARED with the test; if it does not, add it to KEPT with the reason: \
		 {unclassified:#?}"
	);
}

/// A constant declared below the test module of its file would be cut off
/// with it, and its entry would be checked against nothing.
#[test]
fn the_scan_sees_the_usage_ledger_of_a_remote_store() {
	let mut found = Vec::new();
	walk(&src(), &mut found);
	let ledger = ("storage/blob_usage".to_string(), "remote-usage.json".into());
	assert!(found.contains(&ledger));
}

#[test]
fn every_cleared_store_names_a_test_that_still_exists() {
	for entry in CLEARED {
		let (file, function) = entry.proof;
		let text = std::fs::read_to_string(src().join(file))
			.unwrap_or_else(|_| panic!("{}: the test file {file} is gone", entry.store));
		assert!(
			text.contains(&format!("fn {function}(")),
			"{}: {file} has no test {function}",
			entry.store
		);
	}
}

#[test]
fn no_file_is_both_cleared_and_kept() {
	for kept in KEPT {
		assert!(!kept.why.is_empty(), "{} has no reason", kept.file);
		assert!(
			CLEARED.iter().all(|entry| entry.store != kept.file),
			"{} is both cleared and kept",
			kept.file
		);
	}
}

#[test]
fn the_scan_reads_the_forms_the_repository_writes_and_none_it_should_skip() {
	let text = r#"
const FILE: &str = "oauth_refresh.json";
let path = data_dir.join("masked.json");
let both = (dir.join("a.toml"), "b.json");
// "commented.json" is not code
let path = "/etc/epistle/mail.toml";
let nested = "evidence/policy.json";
let other = "not a store.json";
let computed = format!("{name}.json");

#[cfg(test)]
mod tests {
	const IN_TESTS: &str = "inside-tests.json";
}
"#;
	// The two forms the scan is built for, a constant and a `join`, and two on
	// one line; not a comment, a path, a name with spaces, a computed name, or
	// a test module. What it cannot see, a computed name, is the limit the
	// header of this file states.
	assert_eq!(
		store_literals_in(text),
		vec!["oauth_refresh.json", "masked.json", "a.toml", "b.json"]
	);
}

#[test]
fn a_known_name_in_another_folder_is_not_taken_for_the_one_classified() {
	assert!(named("api/oauth", "oauth_refresh.json"));
	assert!(
		!named("storage/new_store", "oauth_refresh.json"),
		"a known name in a folder no entry names is flagged"
	);
	assert!(!named("api/oauth", "new-per-account.json"));
}
