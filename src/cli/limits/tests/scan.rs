//! The scan that ties the catalog to the code: every constant that reads as a
//! limit in the protocol modules is a row of `protocol.rs` or is
//! excused here with a reason.

use super::scan_excused::NOT_A_ROW;
use std::collections::BTreeSet;
use std::path::Path;

/// The directories of the protocol modules, under `src/`. Every file in
/// them is read, so a new file is scanned without being listed here.
const SCANNED_DIRS: &[&str] = &[
	"smtp",
	"pop3",
	"imap",
	"managesieve",
	"sieve",
	"api/jmap",
	"spf",
];

/// Single files outside those directories that hold limits a client meets:
/// the address and header rules, and the mailbox name rules.
const SCANNED_FILES: &[&str] = &[
	"util/validation/mod.rs",
	"util/mailbox_path/mod.rs",
	"util/header/mod.rs",
	"webdav/caldav_busy/mod.rs",
	"webdav/caldav_filter/mod.rs",
	"webdav/quota/mod.rs",
	"webdav/bounds/mod.rs",
];

/// Whether a file holds tests or their support: `x_tests.rs`,
/// `x_tests_y.rs`, `tests.rs`, `x_test_support.rs`.
fn is_test_file(name: &str) -> bool {
	let stem = name.trim_end_matches(".rs");
	stem == "tests"
		|| stem.starts_with("tests_")
		|| stem.ends_with("_tests")
		|| stem.contains("_tests_")
		|| stem.contains("_test_support")
}

/// The source up to the module of tests (`#[cfg(test)]` followed by `mod`).
/// A `#[cfg(test)]` on a single item does not end the code.
fn without_test_module(text: &str) -> String {
	let lines: Vec<&str> = text.lines().collect();
	let end = (0..lines.len())
		.find(|&i| {
			lines[i].trim() == "#[cfg(test)]"
				&& lines.get(i + 1).is_some_and(|next| {
					let next = next.trim_start();
					next.starts_with("mod ") || next.starts_with("pub mod ")
				})
		})
		.unwrap_or(lines.len());
	lines[..end].join("\n")
}

/// The module path of a source file under `src/`, as `a::b`; a `mod.rs`
/// is the module of its directory.
fn module_of(relative: &Path) -> String {
	let mut parts: Vec<String> = relative
		.iter()
		.map(|part| part.to_string_lossy().into_owned())
		.collect();
	if let Some(last) = parts.last_mut() {
		*last = last.trim_end_matches(".rs").to_string();
	}
	if parts.last().is_some_and(|last| last == "mod") {
		parts.pop();
	}
	parts.join("::")
}

/// Every non-test source file under `dir`, with its module path.
fn sources_under(dir: &Path, src: &Path, found: &mut Vec<(String, String)>) {
	let Ok(entries) = std::fs::read_dir(dir) else {
		return;
	};
	for entry in entries.flatten() {
		let path = entry.path();
		let name = entry.file_name().to_string_lossy().into_owned();
		if path.is_dir() {
			if name != "tests" {
				sources_under(&path, src, found);
			}
		} else if name.ends_with(".rs") && !is_test_file(&name) {
			let text = std::fs::read_to_string(&path).expect("read source");
			let code = without_test_module(&text);
			let relative = path.strip_prefix(src).expect("under src");
			found.push((module_of(relative), code));
		}
	}
}

fn protocol_sources() -> Vec<(String, String)> {
	let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
	let mut found = Vec::new();
	for dir in SCANNED_DIRS {
		sources_under(&src.join(dir), &src, &mut found);
	}
	for file in SCANNED_FILES {
		let text = std::fs::read_to_string(src.join(file)).expect("read source");
		found.push((module_of(Path::new(file)), text));
	}
	found
}

/// The lines of `text` that are not comments.
fn code_lines(text: &str) -> String {
	text.lines()
		.filter(|line| !line.trim_start().starts_with("//"))
		.collect::<Vec<_>>()
		.join("\n")
}

/// The `const NAME: <integer or Duration>` declarations of a file whose
/// name reads as a limit.
fn limit_constants(source: &str) -> Vec<&str> {
	source
		.lines()
		.filter_map(|line| {
			let line = line.trim_start();
			let line = ["pub(crate) ", "pub(super) ", "pub "]
				.iter()
				.find_map(|prefix| line.strip_prefix(prefix))
				.unwrap_or(line);
			let rest = line.strip_prefix("const ")?;
			let (name, ty) = rest.split_once(": ")?;
			let ty = ty.split(" =").next().unwrap_or(ty);
			let typed = ["usize", "u8", "u16", "u32", "u64", "i32", "i64", "u128"].contains(&ty)
				|| ty.ends_with("Duration");
			let limit = [
				"MAX_",
				"MIN_",
				"LIMIT",
				"TIMEOUT",
				"WINDOW",
				"_LEN",
				"_BYTES",
				"ITERATIONS",
				"_VALUES",
				"PER_LOOKUP",
			]
			.iter()
			.any(|word| name.contains(word));
			(typed && limit).then_some(name)
		})
		.collect()
}

/// The paths the rows read their values from, without `crate::`.
fn row_sources() -> BTreeSet<String> {
	catalog::fixed()
		.map(|row| row.source.trim_start_matches("crate::").to_string())
		.collect()
}

#[test]
fn every_limit_constant_in_the_protocol_modules_has_a_row() {
	let sources = row_sources();
	let mut unlisted = Vec::new();
	let mut seen = 0;
	for (module, code) in protocol_sources() {
		// A row may name a constant through the module that re-exports it.
		let parent = module
			.rsplit_once("::")
			.map(|(parent, _)| parent.to_string());
		for name in limit_constants(&code) {
			seen += 1;
			let listed = std::iter::once(&module)
				.chain(parent.as_ref())
				.any(|label| sources.contains(&format!("{label}::{name}")));
			let path = format!("{module}::{name}");
			// An excuse may name the constant through the module that re-exports it.
			let reexported = parent.as_ref().map(|parent| format!("{parent}::{name}"));
			let excused = NOT_A_ROW
				.iter()
				.any(|(excused, _)| *excused == path || reexported.as_deref() == Some(*excused));
			if !listed && !excused {
				unlisted.push(path);
			}
		}
	}
	assert!(seen > 50, "the scan found only {seen} limit constants");
	assert!(
		unlisted.is_empty(),
		"limits with no row in src/cli/limits/protocol.rs (add one, or name it in NOT_A_ROW with the reason): {unlisted:#?}"
	);
}

#[test]
fn every_row_names_a_constant_the_scan_finds() {
	let found: BTreeSet<String> = protocol_sources()
		.into_iter()
		.flat_map(|(module, code)| {
			let parent = module
				.rsplit_once("::")
				.map(|(parent, _)| parent.to_string());
			limit_constants(&code)
				.into_iter()
				.flat_map(|name| {
					std::iter::once(format!("{module}::{name}"))
						.chain(parent.iter().map(|parent| format!("{parent}::{name}")))
						.collect::<Vec<_>>()
				})
				.collect::<Vec<_>>()
		})
		.collect();
	for row in catalog::fixed() {
		if row.source.is_empty() || row.source.starts_with("tls::") {
			continue;
		}
		let source = row.source.trim_start_matches("crate::");
		assert!(
			found.contains(source),
			"row `{}` reads `{source}`, which no protocol module defines as a limit constant",
			row.name,
		);
	}
}

#[test]
fn every_excused_constant_still_exists_and_is_not_also_a_row() {
	let sources = protocol_sources();
	let rows = row_sources();
	let keys = code_lines(&format!(
		"{}{}{}",
		include_str!("../mod.rs"),
		include_str!("../keys.rs"),
		include_str!("../catalog.rs")
	));
	for (path, reason) in NOT_A_ROW {
		assert!(!reason.is_empty(), "{path}: say why it is not a row");
		let found = sources.iter().any(|(module, code)| {
			let parent = module.rsplit_once("::").map(|(parent, _)| parent);
			limit_constants(code).iter().any(|name| {
				format!("{module}::{name}") == *path
					|| parent.is_some_and(|parent| format!("{parent}::{name}") == *path)
			})
		});
		assert!(
			found,
			"`{path}` is excused but no protocol module defines it any more"
		);
		assert!(!rows.contains(*path), "`{path}` is a row: drop the excuse");
		if reason.contains("adjustable") {
			let name = path.rsplit("::").next().unwrap();
			assert!(
				keys.contains(name),
				"`{path}` is said to back an adjustable key, but the key code never names it"
			);
		}
	}
}

#[allow(unused_imports)]
use super::super::catalog;
