//! The upgrade record on disk: it reads back as it was written, it is
//! owner-only, and a record that cannot be read still counts as there.

use std::path::PathBuf;

use crate::cli::db_upgrade::marker::{self, Marker, VERSION};

fn record(dump: Option<&str>) -> Marker {
	Marker {
		version: VERSION,
		from: 18,
		to: 19,
		dump: dump.map(PathBuf::from),
		compose: "{\"services\": {}}".to_string(),
	}
}

#[test]
fn a_record_reads_back_as_it_was_written() {
	let dir = tempfile::tempdir().unwrap();
	let written = record(Some("/data/backups/pre-db-upgrade-18-to-19.sql.gz"));
	marker::write(dir.path(), &written).unwrap();
	assert_eq!(marker::read(dir.path()).unwrap(), Some(written));
	assert!(marker::present(dir.path()));
}

#[cfg(unix)]
#[test]
fn a_record_is_owner_only() {
	use std::os::unix::fs::PermissionsExt;
	let dir = tempfile::tempdir().unwrap();
	marker::write(dir.path(), &record(None)).unwrap();
	let mode = std::fs::metadata(marker::location(dir.path()))
		.unwrap()
		.permissions()
		.mode();
	assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn no_record_is_absent_and_removing_it_twice_is_not_an_error() {
	let dir = tempfile::tempdir().unwrap();
	assert_eq!(marker::read(dir.path()).unwrap(), None);
	assert!(!marker::present(dir.path()));
	marker::remove(dir.path()).unwrap();
	marker::write(dir.path(), &record(None)).unwrap();
	marker::remove(dir.path()).unwrap();
	assert!(!marker::present(dir.path()));
}

/// A record whose text cannot be read is still there: a reader that took it
/// for an absent one would start the stack over a move it cannot see.
#[test]
fn a_record_that_cannot_be_read_counts_as_there() {
	let dir = tempfile::tempdir().unwrap();
	std::fs::write(marker::location(dir.path()), b"{ not a record").unwrap();
	assert!(marker::read(dir.path()).is_err());
	assert!(marker::present(dir.path()));
}

/// A record of another format is refused by name, not read as this one.
#[test]
fn a_record_of_another_version_is_refused() {
	let dir = tempfile::tempdir().unwrap();
	let other = Marker {
		version: VERSION + 1,
		..record(None)
	};
	marker::write(dir.path(), &other).unwrap();
	let error = marker::read(dir.path()).expect_err("the version is refused");
	assert!(error.contains("version"), "{error}");
}
