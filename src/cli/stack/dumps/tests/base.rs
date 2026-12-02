//! Tests for the stack's own dumps.

use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, SystemTime};

use super::{KEEP, keep, newest, remove_update};

fn at(secs: u64) -> SystemTime {
	SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
}

#[test]
fn a_dump_is_gzipped_private_and_named_by_utc_time() {
	let dir = tempfile::tempdir().unwrap();
	let path = keep(dir.path(), "pre-0.12.0", b"-- sql", at(1_760_000_000)).unwrap();
	let name = path.file_name().unwrap().to_str().unwrap();
	let id = name
		.strip_prefix("pre-0.12.0-20251009T085320Z-")
		.and_then(|rest| rest.strip_suffix(".sql.gz"))
		.unwrap_or_else(|| panic!("unexpected name {name}"));
	assert_eq!(id.len(), 32, "{name}");
	let parsed = uuid::Uuid::parse_str(id).unwrap();
	assert_eq!(parsed.get_version_num(), 7);
	assert_eq!(
		std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
		0o600
	);
	let mut text = String::new();
	flate2::read::GzDecoder::new(std::fs::File::open(&path).unwrap())
		.read_to_string(&mut text)
		.unwrap();
	assert_eq!(text, "-- sql");
}

#[test]
fn only_the_newest_pre_dumps_are_kept() {
	let dir = tempfile::tempdir().unwrap();
	let backups = dir.path().join("backups");
	std::fs::create_dir_all(&backups).unwrap();
	std::fs::write(backups.join("nightly.tar.gz"), "operator's").unwrap();
	// Oldest first in time; the names sort in a different order, so only a
	// prune by the timestamp keeps the right three.
	for (index, name) in [
		"pre-db-upgrade-17-to-18",
		"pre-0.10.1",
		"pre-0.11.0",
		"pre-0.12.0",
		"pre-0.12.1",
	]
	.iter()
	.enumerate()
	{
		keep(dir.path(), name, b"x", at(1_760_000_000 + index as u64)).unwrap();
	}
	let mut left: Vec<String> = std::fs::read_dir(&backups)
		.unwrap()
		.map(|entry| entry.unwrap().file_name().into_string().unwrap())
		.collect();
	left.sort();
	assert_eq!(left.len(), KEEP + 1, "{left:?}");
	assert!(
		left.contains(&"nightly.tar.gz".to_string()),
		"other files are never pruned"
	);
	assert!(left.iter().any(|name| name.starts_with("pre-0.12.1-")));
	assert!(
		!left.iter().any(|name| name.starts_with("pre-0.10.1-")),
		"{left:?}"
	);
	assert!(
		!left.iter().any(|name| name.starts_with("pre-db-")),
		"{left:?}"
	);
	let newest_dump = newest(dir.path(), "pre-0.12.1-").expect("the newest pre-0.12.1 dump");
	assert!(newest_dump.to_string_lossy().contains("pre-0.12.1-"));
	assert!(newest(dir.path(), "pre-9").is_none());
}

#[test]
fn removing_the_update_dumps_leaves_every_other_file() {
	let dir = tempfile::tempdir().unwrap();
	let backups = dir.path().join("backups");
	std::fs::create_dir_all(&backups).unwrap();
	std::fs::write(backups.join("nightly.tar.gz"), "operator's").unwrap();
	for (index, name) in ["pre-0.12.2", "pre-db-upgrade-17-to-18", "pre-0.12.3"]
		.iter()
		.enumerate()
	{
		keep(dir.path(), name, b"x", at(1_760_000_000 + index as u64)).unwrap();
	}
	// Written after the prune that `keep` runs, which would count it as a dump.
	std::fs::write(backups.join("pre-0.9.0.sql.gz"), "no timestamp").unwrap();
	assert_eq!(remove_update(dir.path()).unwrap(), 2);
	let mut left: Vec<String> = std::fs::read_dir(&backups)
		.unwrap()
		.map(|entry| entry.unwrap().file_name().into_string().unwrap())
		.collect();
	left.sort();
	assert_eq!(left.len(), 3, "{left:?}");
	assert!(left.contains(&"nightly.tar.gz".to_string()));
	assert!(left.contains(&"pre-0.9.0.sql.gz".to_string()));
	assert!(left.iter().any(|name| name.starts_with("pre-db-upgrade-")));
	assert!(newest(dir.path(), "pre-0.12.").is_none());
}

#[test]
fn removing_the_update_dumps_of_a_missing_folder_is_an_error_not_a_panic() {
	let dir = tempfile::tempdir().unwrap();
	assert!(remove_update(dir.path()).is_err());
}

#[test]
fn two_dumps_of_one_name_and_second_both_survive() {
	let dir = tempfile::tempdir().unwrap();
	let first = keep(dir.path(), "pre-0.12.0", b"one", at(1_760_000_000)).unwrap();
	let second = keep(dir.path(), "pre-0.12.0", b"two", at(1_760_000_000)).unwrap();
	assert_ne!(first, second);
	let read = |path: &std::path::Path| {
		let mut text = String::new();
		flate2::read::GzDecoder::new(std::fs::File::open(path).unwrap())
			.read_to_string(&mut text)
			.unwrap();
		text
	};
	assert_eq!(read(&first), "one");
	assert_eq!(read(&second), "two");
}

#[test]
fn dumps_named_before_the_id_and_after_it_are_ordered_together() {
	let dir = tempfile::tempdir().unwrap();
	let backups = dir.path().join("backups");
	std::fs::create_dir_all(&backups).unwrap();
	// Taken by an earlier build, with no id: the oldest and the newest.
	std::fs::write(backups.join("pre-0.10.0-20250101T000000Z.sql.gz"), "a").unwrap();
	std::fs::write(backups.join("pre-0.13.0-20270101T000000Z.sql.gz"), "d").unwrap();
	keep(dir.path(), "pre-0.11.0", b"b", at(1_760_000_000)).unwrap();
	keep(dir.path(), "pre-0.12.0", b"c", at(1_760_000_001)).unwrap();
	let left: Vec<String> = std::fs::read_dir(&backups)
		.unwrap()
		.map(|entry| entry.unwrap().file_name().into_string().unwrap())
		.collect();
	assert_eq!(left.len(), KEEP, "{left:?}");
	assert!(!left.iter().any(|name| name.starts_with("pre-0.10.0-")));
	assert!(left.iter().any(|name| name.starts_with("pre-0.13.0-")));
	let newest_old = newest(dir.path(), "pre-0.13.0-").expect("the old-format dump");
	assert!(newest_old.ends_with("pre-0.13.0-20270101T000000Z.sql.gz"));
	assert_eq!(remove_update(dir.path()).unwrap(), KEEP);
}
