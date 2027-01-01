//! Every audit line is also stored: each source file under `src` that writes
//! lines on the `epistle::api::audit` target calls `keep` once per line.

use std::path::{Path, PathBuf};

const TARGET: &str = "target: \"epistle::api::audit\"";

/// Every source file of the crate outside the test folders, recursively.
fn sources(dir: &Path, found: &mut Vec<PathBuf>) {
	for entry in std::fs::read_dir(dir).expect("a source directory") {
		let path = entry.expect("a directory entry").path();
		let name = path
			.file_name()
			.map(|name| name.to_string_lossy().into_owned())
			.unwrap_or_default();
		if path.is_dir() {
			if name != "tests" {
				sources(&path, found);
			}
		} else if path.extension().is_some_and(|ext| ext == "rs") && !name.contains("tests") {
			found.push(path);
		}
	}
}

#[test]
fn every_audit_line_has_a_call_that_stores_it() {
	let mut files = Vec::new();
	sources(
		&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
		&mut files,
	);
	let mut wrong = Vec::new();
	let mut lines_seen = 0;
	for file in files {
		let text = std::fs::read_to_string(&file).expect("a source file");
		let lines = text.matches(TARGET).count();
		if lines == 0 {
			continue;
		}
		lines_seen += lines;
		let kept = text
			.lines()
			.filter(|line| line.contains("keep(") && !line.contains("fn keep("))
			.count();
		if kept < lines {
			wrong.push(format!(
				"{}: {lines} audit lines, {kept} calls to keep",
				file.display()
			));
		}
	}
	assert!(
		lines_seen > 0,
		"the walk found no audit line: the test is looking in the wrong place"
	);
	assert!(
		wrong.is_empty(),
		"audit events that are not stored: {wrong:#?}"
	);
}
