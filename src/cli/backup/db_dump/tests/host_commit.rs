//! A host restore counts only a `psql` run that printed the `COMMIT` tag, the
//! same rule the container path applies.

use super::*;

#[test]
fn a_host_load_that_exits_zero_without_the_commit_tag_is_an_error() {
	let dir = tempfile::tempdir().expect("tempdir");
	let stub = dir.path().join("bin/psql");
	std::fs::create_dir_all(stub.parent().expect("parent")).expect("mkdir");
	crate::test_support::executable::write_executable(
		&stub,
		b"#!/bin/sh\ncat >/dev/null\nexit 0\n",
	);
	let config: crate::config::Config = toml::from_str(&format!(
		"hostname = \"mail.example.org\"\ndata_dir = {:?}\n\n[database]\nurl = \"postgres://epistle@localhost/epistle\"\n",
		dir.path().join("data")
	))
	.expect("config");
	let db = config.database.as_ref().expect("database");
	let resolver = move |program: &str| (program == "psql").then(|| stub.clone());
	let error = crate::cli::backup::tests::helpers::retry_on_text_file_busy(|| {
		load_dump_with(db, &config.data_dir, b"select 1;\n", &resolver)
	})
	.expect_err("a run without the commit tag is not a restore");
	assert!(
		matches!(error, BackupError::NotCommitted),
		"refused as not committed: {error}"
	);
}

/// A host replay of a dump file, with a `psql` that exits 0 and prints no
/// commit tag: the file is the input, and a run without the tag is not a restore.
#[test]
fn a_host_replay_of_a_dump_file_without_the_commit_tag_is_not_committed() {
	let dir = tempfile::tempdir().expect("tempdir");
	let stub = dir.path().join("bin/psql");
	std::fs::create_dir_all(stub.parent().expect("parent")).expect("mkdir");
	crate::test_support::executable::write_executable(
		&stub,
		b"#!/bin/sh\ncat >/dev/null\nexit 0\n",
	);
	let config: crate::config::Config = toml::from_str(&format!(
		"hostname = \"mail.example.org\"\ndata_dir = {:?}\n\n[database]\nurl = \"postgres://epistle@localhost/epistle\"\n",
		dir.path().join("data")
	))
	.expect("config");
	let db = config.database.as_ref().expect("database");
	let dump = dir.path().join("database.sql");
	std::fs::write(&dump, b"select 1;\n").expect("dump");
	let resolver = move |program: &str| (program == "psql").then(|| stub.clone());
	let error = crate::cli::backup::tests::helpers::retry_on_text_file_busy(|| {
		load_dump_file_with(db, &config.data_dir, &dump, &resolver)
	})
	.expect_err("a run without the commit tag is not a restore");
	assert!(
		matches!(error, BackupError::NotCommitted),
		"refused as not committed: {error}"
	);
}

/// A dump file deleted after the archive was checked is an error of the
/// replay, never a restore that reads as done.
#[test]
fn a_replay_whose_dump_file_is_gone_is_an_error() {
	let dir = tempfile::tempdir().expect("tempdir");
	let stub = dir.path().join("bin/psql");
	std::fs::create_dir_all(stub.parent().expect("parent")).expect("mkdir");
	crate::test_support::executable::write_executable(
		&stub,
		b"#!/bin/sh\ncat >/dev/null\nexit 0\n",
	);
	let config: crate::config::Config = toml::from_str(&format!(
		"hostname = \"mail.example.org\"\ndata_dir = {:?}\n\n[database]\nurl = \"postgres://epistle@localhost/epistle\"\n",
		dir.path().join("data")
	))
	.expect("config");
	let db = config.database.as_ref().expect("database");
	let gone = dir.path().join("deleted.sql");
	let resolver = move |program: &str| (program == "psql").then(|| stub.clone());
	let result = crate::cli::backup::tests::helpers::retry_on_text_file_busy(|| {
		load_dump_file_with(db, &config.data_dir, &gone, &resolver)
	});
	assert!(
		result.is_err(),
		"a replay of a missing dump reported success"
	);
}
