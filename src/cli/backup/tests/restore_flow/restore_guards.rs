//! `epistle restore` must refuse to overwrite an existing `data_dir`
//! or run while the mail service is up, unless `--force` is given;
//! `--dry-run` lists what would be written and changes nothing.

use super::super::*;
use crate::cli::backup::restore_stage::STAGING_DIR;

/// Build the smallest possible archive fixture: one `data/...`
/// entry, no `database.sql` (so the test does not need a stub
/// `psql`). The function is local because the sibling `*_tests_*`
/// files keep this exact fixture private.
fn build_archive_with_one_entry() -> Vec<u8> {
	let entries: Vec<(String, u32, Vec<u8>)> = vec![(
		"data/accounts/alice/new/m1.eml".to_string(),
		0o644,
		b"Subject: hi\r\n\r\nbody".to_vec(),
	)];
	tar_gz(&entries).expect("tar_gz")
}

fn build_config(data_dir: &std::path::Path) -> Config {
	let toml = format!(
		"hostname = \"mail.example.org\"\ndata_dir = \"{}\"\n",
		data_dir.display()
	);
	toml::from_str(&toml).expect("config")
}

/// Without `--force`, restore refuses when `data_dir` already has an
/// account store, and the refusal names the file that triggered it
/// plus the recovery hint.
#[test]
fn restore_refuses_non_empty_data_dir_without_force() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data_dir = dir.path().join("data");
	std::fs::create_dir_all(&data_dir).expect("data dir");
	// Pre-existing artefact: the same file a previous restore would
	// have produced. Picking one the refusal logic checks first
	// (`accounts.toml`) keeps the test focused on the production path.
	std::fs::write(data_dir.join("accounts.toml"), "[[accounts]]\n").expect("preset");
	let archive = build_archive_with_one_entry();
	let config = build_config(&data_dir);
	let mut out = Vec::new();
	let mut status = Vec::new();
	let exit = run_restore(&config, &archive, false, false, &mut out, &mut status);
	assert_ne!(
		exit,
		ExitCode::SUCCESS,
		"non-empty data_dir must be refused"
	);
	let status_text = String::from_utf8(status).unwrap();
	assert!(
		status_text.contains("refusing to restore"),
		"status must explain: {status_text}"
	);
	assert!(
		status_text.contains("accounts.toml"),
		"status must name the offending file: {status_text}"
	);
	assert!(
		status_text.contains("--force"),
		"status must suggest the recovery: {status_text}"
	);
	// The original file must still be there, untouched.
	let after = std::fs::read_to_string(data_dir.join("accounts.toml")).unwrap();
	assert_eq!(after, "[[accounts]]\n");
	// The archive entry must not have been written either.
	assert!(!data_dir.join("accounts/alice/new/m1.eml").exists());
}

/// `--force` lets the restore proceed over an existing account store.
#[test]
fn restore_force_overwrites_existing_data_dir() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data_dir = dir.path().join("data");
	std::fs::create_dir_all(&data_dir).expect("data dir");
	std::fs::write(data_dir.join("accounts.toml"), "[[accounts]]\n").expect("preset");
	let archive = build_archive_with_one_entry();
	let config = build_config(&data_dir);
	let mut out = Vec::new();
	let mut status = Vec::new();
	let exit = run_restore(&config, &archive, true, false, &mut out, &mut status);
	assert_eq!(
		exit,
		ExitCode::SUCCESS,
		"force must let the restore succeed"
	);
	assert!(data_dir.join("accounts/alice/new/m1.eml").exists());
}

/// `--dry-run` lists the entries and writes nothing.
#[test]
fn restore_dry_run_lists_entries_and_writes_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data_dir = dir.path().join("data");
	std::fs::create_dir_all(&data_dir).expect("data dir");
	let archive = build_archive_with_one_entry();
	let config = build_config(&data_dir);
	let mut out = Vec::new();
	let mut status = Vec::new();
	let exit = run_restore(&config, &archive, false, true, &mut out, &mut status);
	assert_eq!(exit, ExitCode::SUCCESS, "dry-run must exit 0");
	let out_text = String::from_utf8(out).unwrap();
	assert!(
		out_text.contains("would restore"),
		"dry-run header missing: {out_text}"
	);
	assert!(
		out_text.contains("data/accounts/alice/new/m1.eml"),
		"dry-run must list the entry: {out_text}"
	);
	// The dry-run path promises no writes; verify it.
	assert!(!data_dir.join("accounts/alice/new/m1.eml").exists());
	// The data directory was empty before this test and stays empty
	// (no `accounts/` subdir created).
	assert!(!data_dir.join("accounts").exists());
}

/// With a database in the archive, the dry-run lists `database.sql`
/// as a separate entry (replayed to psql), and never lays it on disk.
#[test]
fn restore_dry_run_with_database_sql_mentions_psql_but_not_data_dir() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data_dir = dir.path().join("data");
	std::fs::create_dir_all(&data_dir).expect("data dir");
	let mut entries: Vec<(String, u32, Vec<u8>)> = vec![(
		"data/accounts/alice/new/m1.eml".to_string(),
		0o644,
		b"Subject: hi\r\n\r\nbody".to_vec(),
	)];
	entries.push((
		"database.sql".to_string(),
		0o644,
		b"create table x (id int);\n".to_vec(),
	));
	let archive = tar_gz(&entries).expect("tar_gz");
	let config = build_config(&data_dir);
	let mut out = Vec::new();
	let mut status = Vec::new();
	let exit = run_restore(&config, &archive, false, true, &mut out, &mut status);
	assert_eq!(exit, ExitCode::SUCCESS);
	let out_text = String::from_utf8(out).unwrap();
	assert!(out_text.contains("database.sql"), "{out_text}");
	assert!(out_text.contains("psql"), "{out_text}");
	assert!(!data_dir.join("database.sql").exists());
}

/// A dry-run over an empty directory is the simplest green path: it
/// does not trigger the refusal even though `data_dir` exists.
#[test]
fn restore_dry_run_empty_target_does_not_refuse() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data_dir = dir.path().join("data");
	std::fs::create_dir_all(&data_dir).expect("data dir");
	let archive = build_archive_with_one_entry();
	let config = build_config(&data_dir);
	let mut out = Vec::new();
	let mut status = Vec::new();
	let exit = run_restore(&config, &archive, false, true, &mut out, &mut status);
	assert_eq!(exit, ExitCode::SUCCESS);
	let status_text = String::from_utf8(status).unwrap();
	assert!(
		!status_text.contains("refusing"),
		"empty dir must not be refused: {status_text}"
	);
}

/// A restore refused for a non-empty `data_dir` leaves no copy of the archive
/// beside it: the refusal comes before the archive is written to disk.
#[test]
fn a_refused_restore_leaves_no_copy_of_the_archive_beside_data_dir() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data_dir = dir.path().join("data");
	std::fs::create_dir_all(&data_dir).expect("data dir");
	std::fs::write(data_dir.join("accounts.toml"), "[[accounts]]\n").expect("preset");
	let archive = build_archive_with_one_entry();
	let config = build_config(&data_dir);
	let mut out = Vec::new();
	let mut status = Vec::new();
	let exit = run_restore(&config, &archive, false, false, &mut out, &mut status);
	assert_ne!(exit, ExitCode::SUCCESS);
	let copies: Vec<String> = std::fs::read_dir(dir.path())
		.expect("parent")
		.flatten()
		.map(|entry| entry.file_name().to_string_lossy().into_owned())
		.filter(|name| name.starts_with(".epistle-restore-"))
		.collect();
	assert!(copies.is_empty(), "no archive copy was written: {copies:?}");
}

/// A restore onto a host where the parent of `data_dir` does not exist yet
/// creates that parent, as it creates the directories it lays files into.
#[test]
fn restore_creates_a_missing_parent_of_data_dir() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data_dir = dir.path().join("missing/parent/data");
	let archive = build_archive_with_one_entry();
	let config = build_config(&data_dir);
	let mut out = Vec::new();
	let mut status = Vec::new();
	let exit = run_restore(&config, &archive, false, false, &mut out, &mut status);
	assert_eq!(
		exit,
		ExitCode::SUCCESS,
		"{}",
		String::from_utf8_lossy(&status)
	);
	assert!(data_dir.join("accounts/alice/new/m1.eml").exists());
}

/// A restore whose parent cannot be written copies the archive into a folder
/// inside `data_dir`, and that folder is gone when the restore returns.
#[test]
fn restore_stages_the_archive_inside_data_dir_when_the_parent_is_read_only() {
	use std::os::unix::fs::PermissionsExt;
	// SAFETY: geteuid cannot fail.
	if unsafe { libc::geteuid() } == 0 {
		// Root writes into a read-only directory, so this case cannot be made here
		// and the test is skipped, with the reason on stderr. The staging folder
		// itself is checked as any user by `staging_file_is_private_and_its_folder_is_created_alone`.
		eprintln!(
			"skipped restore_stages_the_archive_inside_data_dir_when_the_parent_is_read_only: running as root"
		);
		return;
	}
	let dir = tempfile::tempdir().expect("tempdir");
	let parent = dir.path().join("parent");
	let data_dir = parent.join("data");
	std::fs::create_dir_all(&data_dir).expect("data dir");
	std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o500)).expect("chmod");
	let archive = build_archive_with_one_entry();
	let config = build_config(&data_dir);
	let mut out = Vec::new();
	let mut status = Vec::new();
	let exit = run_restore(&config, &archive, false, false, &mut out, &mut status);
	std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).expect("chmod back");
	assert_eq!(
		exit,
		ExitCode::SUCCESS,
		"{}",
		String::from_utf8_lossy(&status)
	);
	assert!(data_dir.join("accounts/alice/new/m1.eml").exists());
	assert!(
		!data_dir.join(STAGING_DIR).exists(),
		"the staging folder is removed when the restore returns"
	);
}

/// The staging file is private, and its folder is created on its own with mode
/// `0700`, so it is made in the data directory and nowhere else. This runs as
/// any user, so it checks the fallback that a read-only parent takes.
#[test]
fn staging_file_is_private_and_its_folder_is_created_alone() {
	use std::os::unix::fs::PermissionsExt;
	let dir = tempfile::tempdir().expect("tempdir");
	let data_dir = dir.path().join("data");
	std::fs::create_dir(&data_dir).expect("data dir");
	let (file, path, folder) =
		crate::cli::backup::restore_stage::staging_file(&data_dir).expect("staging file");
	drop(file);
	assert_eq!(folder, data_dir.join(STAGING_DIR));
	let folder_mode = std::fs::metadata(&folder)
		.expect("folder")
		.permissions()
		.mode();
	let file_mode = std::fs::metadata(&path).expect("file").permissions().mode();
	assert_eq!(folder_mode & 0o777, 0o700, "the staging folder is private");
	assert_eq!(file_mode & 0o777, 0o600, "the staged file is private");
	std::fs::remove_file(&path).expect("remove the file");
	std::fs::remove_dir(&folder).expect("remove the folder");
}

/// A link where the staging folder should be is refused, and nothing is written
/// through it into the place it points at.
#[test]
fn staging_folder_that_is_a_link_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data_dir = dir.path().join("data");
	let elsewhere = dir.path().join("elsewhere");
	std::fs::create_dir(&data_dir).expect("data dir");
	std::fs::create_dir(&elsewhere).expect("target");
	std::os::unix::fs::symlink(&elsewhere, data_dir.join(STAGING_DIR)).expect("link");
	let result = crate::cli::backup::restore_stage::staging_file(&data_dir);
	assert!(
		result.is_err(),
		"a link named like the staging folder is refused"
	);
	assert_eq!(
		std::fs::read_dir(&elsewhere).expect("target").count(),
		0,
		"nothing is written through the link"
	);
}

/// A dry run onto a data directory whose parent does not exist creates
/// nothing: not the parent, and no copy of the archive beside it.
#[test]
fn a_dry_run_creates_nothing_when_the_parent_of_data_dir_is_missing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let parent = dir.path().join("a");
	let data_dir = parent.join("data");
	let archive = build_archive_with_one_entry();
	let config = build_config(&data_dir);
	let mut out = Vec::new();
	let mut status = Vec::new();
	let exit = run_restore(&config, &archive, false, true, &mut out, &mut status);
	assert_eq!(
		exit,
		ExitCode::SUCCESS,
		"{}",
		String::from_utf8_lossy(&status)
	);
	assert!(!parent.exists(), "a dry run created the parent of data_dir");
	let left: Vec<String> = std::fs::read_dir(dir.path())
		.expect("tempdir")
		.flatten()
		.map(|entry| entry.file_name().to_string_lossy().into_owned())
		.collect();
	assert!(left.is_empty(), "a dry run left {left:?} behind");
}

/// A restore that finds another restore holding the lock of the data
/// directory fails before it writes anything.
#[test]
fn a_restore_is_refused_while_another_holds_the_data_directory_lock() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data_dir = dir.path().join("data");
	std::fs::create_dir(&data_dir).expect("data dir");
	let _held = crate::cli::backup::restore_lock::take(&data_dir)
		.expect("lock")
		.expect("the first lock is free");
	let archive = build_archive_with_one_entry();
	let config = build_config(&data_dir);
	let mut out = Vec::new();
	let mut status = Vec::new();
	let exit = run_restore(&config, &archive, false, false, &mut out, &mut status);
	assert_ne!(exit, ExitCode::SUCCESS);
	assert!(
		!data_dir.join("accounts").exists(),
		"files were written under a held lock"
	);
}

/// A staging path that is a regular file is refused, with the path named,
/// and the file is left as it was.
#[test]
fn a_staging_path_that_is_a_regular_file_is_refused_with_its_path() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data_dir = dir.path().join("data");
	std::fs::create_dir(&data_dir).expect("data dir");
	let blocker = data_dir.join(STAGING_DIR);
	std::fs::write(&blocker, b"not a folder").expect("blocker");
	let error = crate::cli::backup::restore_stage::staging_file(&data_dir)
		.expect_err("a regular file is not a staging folder");
	let message = error.to_string();
	assert!(
		message.contains("is not a directory, so the archive cannot be staged there"),
		"{message}"
	);
	assert!(
		message.contains(&blocker.display().to_string()),
		"{message}"
	);
	assert_eq!(std::fs::read(&blocker).expect("blocker"), b"not a folder");
}

/// The members of an archive are counted while it is read: one past the bound
/// is refused, and an archive at the bound is read.
#[test]
fn an_archive_with_more_members_than_the_bound_is_refused_while_it_is_read() {
	let entries: Vec<(String, u32, Vec<u8>)> = (0..3)
		.map(|index| (format!("data/m{index}.eml"), 0o644, b"body".to_vec()))
		.collect();
	let bytes = tar_gz(&entries).expect("tar_gz");
	let dir = tempfile::tempdir().expect("tempdir");
	let read = |bound: usize| {
		let reader = crate::cli::backup::tar_format::Reader::new(
			flate2::bufread::GzDecoder::new(&bytes[..]),
			u64::MAX,
		);
		crate::cli::backup::restore_listing::inspect(reader, dir.path(), false, bound, usize::MAX)
	};
	assert!(
		read(2).is_err(),
		"a third member was counted past the bound"
	);
	assert!(read(3).is_ok(), "an archive at the bound was refused");
}

/// The names of moved accounts are links: the folder that holds them is found
/// among any number of them.
#[test]
fn restore_refuses_a_data_dir_whose_accounts_have_moved() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data_dir = dir.path().join("data");
	let accounts = data_dir.join("accounts");
	std::fs::create_dir_all(accounts.join("by-id")).expect("folders");
	for n in 0..64 {
		std::os::unix::fs::symlink(format!("by-id/{n}"), accounts.join(format!("a{n}")))
			.expect("name");
	}
	let mut out = Vec::new();
	let mut status = Vec::new();
	let exit = run_restore(
		&build_config(&data_dir),
		&build_archive_with_one_entry(),
		false,
		false,
		&mut out,
		&mut status,
	);
	assert_ne!(
		exit,
		ExitCode::SUCCESS,
		"moved accounts were taken for none"
	);
	let status = String::from_utf8(status).expect("utf8");
	assert!(status.contains("accounts/by-id"), "{status}");
}

/// `data` as a server left it after moving the folder of `alice`.
fn moved_account(data: &std::path::Path) -> std::path::PathBuf {
	let accounts = data.join("accounts");
	let folder = accounts.join("by-id/018f2f4e-1111-7222-8333-444455556666");
	std::fs::create_dir_all(folder.join("new")).expect("folder");
	std::fs::write(accounts.join("by-id/.by-id"), "").expect("mark");
	std::fs::write(folder.join(".account-name"), "alice\n").expect("record");
	std::os::unix::fs::symlink(
		"by-id/018f2f4e-1111-7222-8333-444455556666",
		accounts.join("alice"),
	)
	.expect("name");
	folder
}

/// Restore the one-entry archive over `data`, and say what was reported.
fn restored(config: &Config, force: bool, dry_run: bool) -> (ExitCode, String) {
	let mut out = Vec::new();
	let mut status = Vec::new();
	let archive = build_archive_with_one_entry();
	let exit = run_restore(config, &archive, force, dry_run, &mut out, &mut status);
	(exit, String::from_utf8(status).expect("utf8"))
}

#[test]
fn a_dry_run_over_a_moved_account_refuses_what_the_restore_would() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	let folder = moved_account(&data);
	let outside = dir.path().join("outside");
	std::fs::create_dir(&outside).expect("outside");
	std::fs::remove_dir(folder.join("new")).expect("inbox");
	std::os::unix::fs::symlink(&outside, folder.join("new")).expect("link");
	let config = build_config(&data);

	let (exit, _) = restored(&config, true, true);
	assert_ne!(exit, ExitCode::SUCCESS, "the dry run passed it");
	let (exit, _) = restored(&config, true, false);
	assert_ne!(exit, ExitCode::SUCCESS);
	assert!(data.join("accounts/alice").is_symlink());
}

#[test]
fn a_restore_over_a_moved_account_lays_the_mail_under_its_name() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	let folder = moved_account(&data);
	let config = build_config(&data);

	let (exit, status) = restored(&config, true, true);
	assert_eq!(exit, ExitCode::SUCCESS, "{status}");
	assert!(!folder.join("new/m1.eml").exists());

	let (exit, status) = restored(&config, true, false);
	assert_eq!(exit, ExitCode::SUCCESS, "{status}");
	// The archive names the account, so the folder goes back under the name;
	// the next start moves it.
	assert!(!data.join("accounts/alice").is_symlink());
	assert!(data.join("accounts/alice/new/m1.eml").is_file());
	assert!(!data.join("accounts/by-id").exists());
}

#[test]
fn a_refused_restore_leaves_the_folders_where_they_were() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	let folder = moved_account(&data);
	let config: Config = toml::from_str(&format!(
		"hostname = \"mail.example.org\"\ndata_dir = \"{}\"\n\
		 [database]\nurl = \"postgres://epistle@localhost/epistle\"\n",
		data.display()
	))
	.expect("config");

	// The archive has no database dump and a database is configured.
	let (exit, status) = restored(&config, true, false);

	assert_ne!(exit, ExitCode::SUCCESS, "{status}");
	assert!(data.join("accounts/alice").is_symlink(), "given back");
	assert!(folder.join(".account-name").is_file());
}

#[test]
fn the_empty_container_alone_is_not_an_account() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	std::fs::create_dir_all(data.join("accounts/by-id")).expect("folders");
	std::fs::write(data.join("accounts/by-id/.by-id"), "").expect("mark");

	let (exit, status) = restored(&build_config(&data), false, false);

	assert_eq!(exit, ExitCode::SUCCESS, "{status}");
}

#[test]
fn a_forced_restore_keeps_the_moved_mail_the_archive_does_not_hold() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	let alice = moved_account(&data);
	std::fs::write(alice.join("new/old.eml"), "old").expect("mail");
	let accounts = data.join("accounts");
	let bob = accounts.join("by-id/018f2f4e-3333-7222-8333-444455556666");
	std::fs::create_dir_all(bob.join("new")).expect("folder");
	std::fs::write(bob.join(".account-name"), "bob\n").expect("record");
	std::fs::write(bob.join("new/bob.eml"), "bob").expect("mail");
	std::os::unix::fs::symlink(
		"by-id/018f2f4e-3333-7222-8333-444455556666",
		accounts.join("bob"),
	)
	.expect("name");

	let (exit, status) = restored(&build_config(&data), true, false);
	assert_eq!(exit, ExitCode::SUCCESS, "{status}");
	assert!(accounts.join("alice/new/m1.eml").is_file());
	let read = |file: &str| std::fs::read_to_string(accounts.join(file)).expect("kept mail");
	assert_eq!(read("alice/new/old.eml"), "old");
	assert_eq!(read("bob/new/bob.eml"), "bob");
}
