//! A file that disappears between the listing of the data directory and its
//! read is left out of the archive and counted, and the backup still succeeds.

use super::helpers::*;
use super::*;
use std::path::PathBuf;

/// Remove `path` at the open that follows the walk's first listing.
fn remove_before_the_next_open(path: PathBuf) {
	crate::util::fs_walk::rooted::hook::set(move || {
		let path = path.clone();
		crate::util::fs_walk::rooted::hook::set(move || {
			let _ = std::fs::remove_file(&path);
		});
	});
}

#[test]
fn a_file_that_vanishes_during_the_walk_is_left_out_and_counted() {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::write(dir.path().join("a.bin"), b"alpha").expect("write a");
	std::fs::write(dir.path().join("b.bin"), b"bravo").expect("write b");
	let config: Config = toml::from_str(&format!(
		"hostname = \"mail.example.org\"\ndata_dir = {:?}\n",
		dir.path()
	))
	.expect("config");
	remove_before_the_next_open(dir.path().join("b.bin"));
	let mut out = Vec::new();
	let mut warnings = Vec::new();
	assert_eq!(run(&config, &mut out, &mut warnings), ExitCode::SUCCESS);
	let names: Vec<String> = read_tar(&gunzip(&out))
		.into_iter()
		.map(|(name, _)| name)
		.collect();
	assert_eq!(names, vec!["data/a.bin".to_string()]);
	let warnings = String::from_utf8_lossy(&warnings);
	assert!(
		warnings.contains("1 file vanished"),
		"the vanished file is counted: {warnings}"
	);
}
