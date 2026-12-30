//! The start removes the temporary files that a killed write left.

use std::time::{Duration, SystemTime};

#[test]
fn a_start_removes_an_old_temporary_file_of_a_killed_write() {
	let dir = tempfile::tempdir().expect("tempdir");
	let left = dir
		.path()
		.join("accounts.toml.01900000-0000-7000-8000-000000000001.tmp");
	std::fs::write(&left, b"part").expect("write");
	std::fs::File::options()
		.write(true)
		.open(&left)
		.expect("open")
		.set_modified(SystemTime::now() - Duration::from_secs(7_200))
		.expect("set the age");

	// The start judges the age at a later time, since a file written now is
	// as young as its change time says.
	let later = SystemTime::now() + Duration::from_secs(7_200);
	super::super::super::startup::prepare_data_dir(dir.path(), later)
		.join()
		.expect("the sweep ends");

	assert!(!left.exists());
}

#[test]
fn a_start_keeps_a_young_temporary_file_of_a_write_in_progress() {
	let dir = tempfile::tempdir().expect("tempdir");
	let young = dir
		.path()
		.join("accounts.toml.01900000-0000-7000-8000-000000000002.tmp");
	std::fs::write(&young, b"part").expect("write");

	// Judged at the real time, the file was written just now and is as young
	// as a write in progress by a process that shares the store.
	super::super::super::startup::prepare_data_dir(dir.path(), SystemTime::now())
		.join()
		.expect("the sweep ends");

	assert!(young.exists());
}
