//! Tests for the `epistle restore` flow and the host-side failure
//! paths of `epistle backup`: the entry point reads a tar.gz from
//! stdin, lays the `data/` entries down under `data_dir`, and replays
//! `database.sql` when the configuration has a `[database]` section.
//! The host-side and the container-side `load_dump` paths are
//! exercised by faking the program resolver rather than mutating the
//! process `PATH` (which would race other parallel tests).

use super::super::*;

/// The path of `database.sql` inside the backup archive. Re-exposed
/// here so the test reads as one block; the production path uses the
/// same constant.
const DB_SQL: &str = super::super::DATABASE_SQL_NAME;

/// Build a tar.gz archive that contains one `data/...` entry and an
/// optional `database.sql` entry. The helper keeps the tests free of
/// the tar/gzip details so each test reads as a single scenario.
fn build_archive_with_database_sql(sql: Option<&[u8]>) -> Vec<u8> {
	let mut entries: Vec<(String, u32, Vec<u8>)> = vec![(
		"data/accounts/alice/new/m1.eml".to_string(),
		0o644,
		b"Subject: hi\r\n\r\nbody".to_vec(),
	)];
	if let Some(sql) = sql {
		entries.push((DB_SQL.to_string(), 0o644, sql.to_vec()));
	}
	tar_gz(&entries).expect("tar_gz")
}

/// A resolver that returns the absolute path of a stub for a known
/// set of program names, and falls through to the default for
/// everything else. The test installs a stub in a tempdir and the
/// resolver points the spec at the tempdir path. The default
/// resolver in production never sees a relative path; this test
/// resolver only handles the binaries the test cares about.
///
/// Returns `(name, path)` pairs by `String` + `PathBuf` so the
/// closure owns its data and the resolver can be passed straight
/// into the run-with path. The `stubs` argument is collected into
/// the closure and outlives the returned value, so the test that
/// uses the resolver does not need to keep `stubs` alive.
fn stub_resolver(
	stubs: Vec<(String, std::path::PathBuf)>,
) -> impl Fn(&str) -> Option<std::path::PathBuf> {
	move |program: &str| {
		stubs
			.iter()
			.find(|(name, _)| name == program)
			.map(|(_, path)| path.clone())
	}
}

/// Write a shell-stub script at `path` and make it executable. The
/// body is a `sh` script; the simplest case is `exit 0` or a `printf`
/// of canned stdout.
fn write_shell_stub(path: &std::path::Path, body: &[u8]) {
	if let Some(parent) = path.parent() {
		std::fs::create_dir_all(parent).expect("mkdir stub parent");
	}
	crate::test_support::executable::write_executable(path, body);
}

#[test]
fn run_restore_lays_down_data_files_from_archive() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data_dir = dir.path().join("data");
	std::fs::create_dir_all(&data_dir).expect("data dir");
	let archive = build_archive_with_database_sql(None);
	let toml = format!(
		"hostname = \"mail.example.org\"\ndata_dir = \"{}\"\n",
		data_dir.display()
	);
	let config: Config = toml::from_str(&toml).expect("config");
	let mut out = Vec::new();
	let mut status = Vec::new();
	assert_eq!(
		run_restore(&config, &archive, true, false, &mut out, &mut status),
		ExitCode::SUCCESS
	);
	let restored = data_dir.join("accounts/alice/new/m1.eml");
	let body = std::fs::read(&restored).expect("read restored");
	assert_eq!(body, b"Subject: hi\r\n\r\nbody");
}

#[test]
fn run_restore_fails_when_archive_carries_database_sql_but_psql_errors() {
	let dir = tempfile::tempdir().expect("tempdir");
	let bin = dir.path().join("bin");
	let psql_stub = bin.join("psql");
	write_shell_stub(
		&psql_stub,
		b"#!/bin/sh\necho 'FATAL: relation \"x\" does not exist' >&2\nexit 1\n",
	);
	let data_dir = dir.path().join("data");
	std::fs::create_dir_all(&data_dir).expect("data dir");
	let archive = build_archive_with_database_sql(Some(b"create table x (id int);\n"));
	let toml = format!(
		"hostname = \"mail.example.org\"\ndata_dir = \"{}\"\n\
		 \n[database]\nurl = \"postgres://epistle@localhost/epistle\"\n",
		data_dir.display()
	);
	let config: Config = toml::from_str(&toml).expect("config");
	let mut out = Vec::new();
	let mut status = Vec::new();
	let resolver = stub_resolver(vec![("psql".to_string(), psql_stub.clone())]);
	let exit = run_restore_with(
		&config,
		&archive,
		true,
		false,
		&mut out,
		&mut status,
		&resolver,
	);
	assert_ne!(
		exit,
		ExitCode::SUCCESS,
		"psql failed; restore must not be green"
	);
}

#[test]
fn run_restore_fails_when_archive_has_no_database_sql_but_database_is_configured() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data_dir = dir.path().join("data");
	std::fs::create_dir_all(&data_dir).expect("data dir");
	let archive = build_archive_with_database_sql(None);
	let toml = format!(
		"hostname = \"mail.example.org\"\ndata_dir = \"{}\"\n\
		 \n[database]\nurl = \"postgres://epistle@localhost/epistle\"\n",
		data_dir.display()
	);
	let config: Config = toml::from_str(&toml).expect("config");
	let mut out = Vec::new();
	let mut status = Vec::new();
	assert_ne!(
		run_restore(&config, &archive, true, false, &mut out, &mut status),
		ExitCode::SUCCESS,
		"a configured database with no SQL in the archive is a restore error"
	);
}

#[test]
fn run_restore_fails_on_empty_archive() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data_dir = dir.path().join("data");
	std::fs::create_dir_all(&data_dir).expect("data dir");
	let toml = format!(
		"hostname = \"mail.example.org\"\ndata_dir = \"{}\"\n",
		data_dir.display()
	);
	let config: Config = toml::from_str(&toml).expect("config");
	let mut out = Vec::new();
	let mut status = Vec::new();
	assert_ne!(
		run_restore(&config, &[], true, false, &mut out, &mut status),
		ExitCode::SUCCESS,
		"empty bytes are not a valid archive"
	);
}

#[test]
fn backup_restore_round_trip_includes_database_sql() {
	// The simpler of the round-trips: build a tar.gz through the real
	// `tar_gz` path with a `database.sql` entry, then read it back
	// through `read_tar_entries` and confirm the SQL is in there.
	let sql = b"create table foo (id int);\n";
	let archive = build_archive_with_database_sql(Some(sql));
	let entries = helpers::read_tar_entries(&helpers::gunzip(&archive));
	let (name, _, content) = entries
		.iter()
		.find(|(n, _, _)| n == DB_SQL)
		.expect("database.sql in archive");
	assert_eq!(name, DB_SQL);
	assert_eq!(content, sql);
}

#[test]
fn backup_with_database_writes_the_dump_bytes_into_the_archive() {
	// Host path: no compose file, the `pg_dump` resolver returns a
	// stub that prints the SQL. The archive must carry a
	// `database.sql` entry with those bytes.
	let dir = tempfile::tempdir().expect("tempdir");
	let bin = dir.path().join("bin");
	let pg_dump_stub = bin.join("pg_dump");
	// The stub ends with pg_dump's closing marker, because a dump whose
	// stdout does not carry it is refused as truncated.
	write_shell_stub(
		&pg_dump_stub,
		b"#!/bin/sh\nprintf 'CREATE TABLE accounts (id int);\\n-- PostgreSQL database dump complete\\n'\n",
	);
	let data_dir = dir.path().join("data");
	std::fs::create_dir_all(&data_dir).expect("data dir");
	std::fs::write(data_dir.join("seed.eml"), b"seed").expect("seed");
	let toml = format!(
		"hostname = \"mail.example.org\"\ndata_dir = \"{}\"\n\
		 \n[database]\nurl = \"postgres://epistle@localhost/epistle\"\n",
		data_dir.display()
	);
	let config: Config = toml::from_str(&toml).expect("config");
	let resolver = stub_resolver(vec![("pg_dump".to_string(), pg_dump_stub.clone())]);
	let mut archive = Vec::new();
	let mut warnings = Vec::new();
	let exit = run_with(&config, &mut archive, &mut warnings, &resolver);
	assert_eq!(
		exit,
		ExitCode::SUCCESS,
		"backup must run green against the stub pg_dump"
	);
	let entries = helpers::read_tar_entries(&helpers::gunzip(&archive));
	let sql_entry = entries
		.iter()
		.find(|(n, _, _)| n == DB_SQL)
		.expect("database.sql entry must be present");
	assert!(sql_entry.2.starts_with(b"CREATE TABLE"));
}

#[test]
fn backup_fails_when_pg_dump_exits_non_zero() {
	let dir = tempfile::tempdir().expect("tempdir");
	let bin = dir.path().join("bin");
	let pg_dump_stub = bin.join("pg_dump");
	write_shell_stub(
		&pg_dump_stub,
		b"#!/bin/sh\necho 'connection refused' >&2\nexit 2\n",
	);
	let data_dir = dir.path().join("data");
	std::fs::create_dir_all(&data_dir).expect("data dir");
	let toml = format!(
		"hostname = \"mail.example.org\"\ndata_dir = \"{}\"\n\
		 \n[database]\nurl = \"postgres://epistle@localhost/epistle\"\n",
		data_dir.display()
	);
	let config: Config = toml::from_str(&toml).expect("config");
	let resolver = stub_resolver(vec![("pg_dump".to_string(), pg_dump_stub.clone())]);
	let mut archive = Vec::new();
	let mut warnings = Vec::new();
	let exit = run_with(&config, &mut archive, &mut warnings, &resolver);
	assert_ne!(
		exit,
		ExitCode::SUCCESS,
		"a non-zero pg_dump must make `epistle backup` exit non-zero, not silently skip the database"
	);
}

#[test]
fn backup_fails_when_pg_dump_produces_no_output() {
	let dir = tempfile::tempdir().expect("tempdir");
	let bin = dir.path().join("bin");
	let pg_dump_stub = bin.join("pg_dump");
	// Exits 0 but produces nothing. The empty-output branch is the
	// one that catches a connection that dropped mid-stream.
	write_shell_stub(&pg_dump_stub, b"#!/bin/sh\nexit 0\n");
	let data_dir = dir.path().join("data");
	std::fs::create_dir_all(&data_dir).expect("data dir");
	let toml = format!(
		"hostname = \"mail.example.org\"\ndata_dir = \"{}\"\n\
		 \n[database]\nurl = \"postgres://epistle@localhost/epistle\"\n",
		data_dir.display()
	);
	let config: Config = toml::from_str(&toml).expect("config");
	let resolver = stub_resolver(vec![("pg_dump".to_string(), pg_dump_stub.clone())]);
	let mut archive = Vec::new();
	let mut warnings = Vec::new();
	let exit = run_with(&config, &mut archive, &mut warnings, &resolver);
	assert_ne!(
		exit,
		ExitCode::SUCCESS,
		"empty pg_dump output must make `epistle backup` exit non-zero"
	);
}

#[test]
fn backup_fails_when_pg_dump_binary_is_missing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data_dir = dir.path().join("data");
	std::fs::create_dir_all(&data_dir).expect("data dir");
	let toml = format!(
		"hostname = \"mail.example.org\"\ndata_dir = \"{}\"\n\
		 \n[database]\nurl = \"postgres://epistle@localhost/epistle\"\n",
		data_dir.display()
	);
	let config: Config = toml::from_str(&toml).expect("config");
	// A resolver that always returns `None` (the default behaviour)
	// is the only way to be sure `Command::new` looks up `pg_dump` on
	// the host `PATH` exactly the way production does. A test that
	// wanted to "fake" the missing case would stub `pg_dump` to
	// fail; this test does the opposite and relies on the host
	// having no `pg_dump` to look up, which is the real-world
	// failure mode the issue describes.
	//
	// We can't actually delete the system `pg_dump` from `PATH` for
	// this test, so we exercise the variant directly: `BinaryMissing`
	// surfaces from `run_command_capturing_stdout_with` when the
	// resolved path does not exist. The resolver below returns a
	// non-existent path.
	let bogus = dir.path().join("no-such-pg_dump");
	let resolver = move |program: &str| {
		if program == "pg_dump" {
			Some(bogus.clone())
		} else {
			None
		}
	};
	let mut archive = Vec::new();
	let mut warnings = Vec::new();
	let exit = run_with(&config, &mut archive, &mut warnings, &resolver);
	assert_ne!(
		exit,
		ExitCode::SUCCESS,
		"a missing pg_dump must make `epistle backup` exit non-zero"
	);
}

#[allow(unused_imports)]
use super::super::helpers;

/// Run a whole restore of one account into `data_dir` and return the mode of
/// `data_dir` after it.
fn restore_mode_of_target(data_dir: &std::path::Path) -> u32 {
	use std::os::unix::fs::PermissionsExt;
	let archive = build_archive_with_database_sql(None);
	let toml = format!(
		"hostname = \"mail.example.org\"\ndata_dir = \"{}\"\n",
		data_dir.display()
	);
	let config: Config = toml::from_str(&toml).expect("config");
	let mut out = Vec::new();
	let mut status = Vec::new();
	assert_eq!(
		run_restore(&config, &archive, true, false, &mut out, &mut status),
		ExitCode::SUCCESS,
		"{}",
		String::from_utf8_lossy(&status)
	);
	std::fs::metadata(data_dir)
		.expect("target")
		.permissions()
		.mode()
		& 0o777
}

#[test]
fn a_missing_restore_target_is_made_owner_only_whatever_the_umask() {
	// Holds under the usual umask (022 or 002): the lock makes the directory
	// with 0700, which no umask that leaves the owner bits alone widens.
	let dir = tempfile::tempdir().expect("tempdir");
	let data_dir = dir.path().join("data");
	assert_eq!(restore_mode_of_target(&data_dir), 0o700);
}

#[test]
fn an_existing_restore_target_keeps_its_mode() {
	use std::os::unix::fs::PermissionsExt;
	let dir = tempfile::tempdir().expect("tempdir");
	let data_dir = dir.path().join("data");
	std::fs::create_dir_all(&data_dir).expect("data dir");
	std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o750)).expect("chmod");
	assert_eq!(restore_mode_of_target(&data_dir), 0o750);
}

/// The archive of `src`: every regular file of the data directory, except the
/// account links (an archive holds no links) and the folders outside `by-id`.
fn archive_of(src: &std::path::Path) -> Vec<u8> {
	fn walk(root: &std::path::Path, dir: &std::path::Path, out: &mut Vec<(String, u32, Vec<u8>)>) {
		for entry in std::fs::read_dir(dir).expect("read dir") {
			let path = entry.expect("entry").path();
			let rel = path
				.strip_prefix(root)
				.expect("under root")
				.to_string_lossy()
				.to_string();
			let kind = std::fs::symlink_metadata(&path).expect("metadata");
			if kind.file_type().is_symlink() {
				continue;
			}
			if kind.is_dir() {
				walk(root, &path, out);
			} else if rel.starts_with("accounts/") && !rel.starts_with("accounts/by-id/") {
				continue;
			} else {
				out.push((
					format!("data/{rel}"),
					0o644,
					std::fs::read(&path).expect("read"),
				));
			}
		}
	}
	let mut entries = Vec::new();
	walk(src, src, &mut entries);
	tar_gz(&entries).expect("tar_gz")
}

/// The data of one account `alice` as a source store: its identifier and the
/// archive of the data directory.
fn archive_with_alice() -> (String, Vec<u8>) {
	use crate::directory_store::{AccountStore, DynamicAccount};
	let src = tempfile::tempdir().expect("tempdir");
	let src_data = src.path().join("data");
	std::fs::create_dir_all(&src_data).expect("data dir");
	let store = AccountStore::open(
		&src_data,
		vec!["example.org".to_string()],
		std::collections::HashMap::new(),
		Vec::new(),
	)
	.expect("open");
	store
		.add(DynamicAccount {
			name: "alice".to_string(),
			addresses: vec!["alice@example.org".to_string()],
			password_hash: "$argon2id$stub".to_string(),
			..Default::default()
		})
		.expect("add alice");
	let id = store.accounts_with_ids()[0].1.to_string();
	drop(store);
	let folder = src_data.join("accounts/by-id").join(&id);
	std::fs::create_dir_all(folder.join("new")).expect("folder");
	std::fs::write(src_data.join("accounts/by-id/.by-id"), "").expect("mark");
	std::fs::write(folder.join(".account-name"), "alice\n").expect("name record");
	std::fs::write(folder.join("new/m1.eml"), b"Subject: hi\r\n\r\nbody").expect("mail");
	(id, archive_of(&src_data))
}

/// Run a restore of `archive` into `target` and return its exit code and its
/// status text.
fn restore_into(target: &std::path::Path, archive: &[u8]) -> (ExitCode, String) {
	let toml = format!(
		"hostname = \"mail.example.org\"\ndata_dir = \"{}\"\n",
		target.display()
	);
	let config: Config = toml::from_str(&toml).expect("config");
	let mut out = Vec::new();
	let mut status = Vec::new();
	let code = run_restore(&config, archive, true, false, &mut out, &mut status);
	(code, String::from_utf8_lossy(&status).to_string())
}

#[test]
fn a_restore_whose_account_folder_cannot_be_linked_fails_and_names_the_folder() {
	let (id, archive) = archive_with_alice();
	// The target holds a regular file where the link of `alice` belongs: the
	// relink does not replace it.
	let dir = tempfile::tempdir().expect("tempdir");
	let target = dir.path().join("target");
	std::fs::create_dir_all(target.join("accounts")).expect("accounts");
	std::fs::write(target.join("accounts/alice"), b"not a link").expect("obstacle");
	let (code, status) = restore_into(&target, &archive);
	assert_eq!(code, ExitCode::FAILURE, "{status}");
	assert!(status.contains(&id), "{status}");
	assert!(status.contains("the files are restored"), "{status}");
	assert!(
		target
			.join("accounts/by-id")
			.join(&id)
			.join("new/m1.eml")
			.is_file(),
		"the files are restored"
	);
}

#[test]
fn a_restore_leaves_a_stray_folder_of_the_target_alone() {
	let (_id, archive) = archive_with_alice();
	let dir = tempfile::tempdir().expect("tempdir");
	let target = dir.path().join("target");
	// A folder already in the target that the archive does not hold, with no link.
	let stray = target
		.join("accounts/by-id")
		.join(crate::directory_store::AccountId::new().to_string());
	std::fs::create_dir_all(stray.join("new")).expect("stray");
	std::fs::write(stray.join("new/old.eml"), b"Subject: old\r\n\r\nbody").expect("mail");
	let (code, status) = restore_into(&target, &archive);
	assert_eq!(code, ExitCode::SUCCESS, "{status}");
	assert!(
		stray.join("new/old.eml").is_file(),
		"the stray folder is kept"
	);
}

#[test]
fn a_normal_restore_into_an_empty_target_links_the_account_and_exits_zero() {
	let (id, archive) = archive_with_alice();
	let dir = tempfile::tempdir().expect("tempdir");
	let target = dir.path().join("target");
	let (code, status) = restore_into(&target, &archive);
	assert_eq!(code, ExitCode::SUCCESS, "{status}");
	let link = target.join("accounts/alice");
	assert!(link.is_symlink(), "accounts/alice is a link");
	assert_eq!(
		std::fs::read_link(&link).expect("link"),
		std::path::PathBuf::from("by-id").join(&id)
	);
}
