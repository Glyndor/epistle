//! A restore over moved account folders takes the store exclusively: it makes
//! and undoes the links a running server reads through.

use super::*;
use crate::storage::lock::FileLock;
use clap::Parser;

#[test]
fn a_restore_over_moved_folders_excludes_the_server() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	std::fs::create_dir_all(data.join("accounts/by-id")).expect("folders");
	std::fs::write(data.join("accounts/by-id/.by-id"), "").expect("mark");
	let config = dir.path().join("mail.toml");
	std::fs::write(
		&config,
		format!(
			"hostname = \"mail.example.org\"\ndomains = [\"example.org\"]\ndata_dir = {:?}\n",
			data.display().to_string()
		),
	)
	.expect("write config");
	std::fs::set_permissions(&config, std::os::unix::fs::PermissionsExt::from_mode(0o600))
		.expect("chmod config");
	let path = config.to_str().expect("utf8 path");
	let parse = |extra: &[&str]| {
		let argv = ["epistle", "restore", "--config", path];
		Cli::try_parse_from(argv.iter().chain(extra)).expect("arguments parse")
	};

	let server = FileLock::store_shared(&data).expect("server lease");
	assert!(
		store_access::guard(&parse(&[]).command).is_err(),
		"restored beside a running server"
	);
	store_access::guard(&parse(&["--dry-run"]).command).expect("a dry run only reads");
	drop(server);
	store_access::guard(&parse(&[]).command).expect("the server is stopped");
}

#[test]
fn a_restore_over_the_old_layout_takes_the_store_exclusively_even_with_force() {
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	std::fs::create_dir_all(data.join("accounts/alice")).expect("legacy folder");
	let config = dir.path().join("mail.toml");
	std::fs::write(
		&config,
		format!(
			"hostname = \"mail.example.org\"\ndomains = [\"example.org\"]\ndata_dir = {:?}\n",
			data.display().to_string()
		),
	)
	.expect("write config");
	std::fs::set_permissions(&config, std::os::unix::fs::PermissionsExt::from_mode(0o600))
		.expect("chmod config");
	let path = config.to_str().expect("utf8 path");
	let parse = |extra: &[&str]| {
		let argv = ["epistle", "restore", "--config", path];
		Cli::try_parse_from(argv.iter().chain(extra)).expect("arguments parse")
	};

	let server = FileLock::store_shared(&data).expect("server lease");
	assert!(
		store_access::guard(&parse(&[]).command).is_err(),
		"restored beside a running server"
	);
	assert!(
		store_access::guard(&parse(&["--force"]).command).is_err(),
		"--force does not bypass the running server"
	);
	store_access::guard(&parse(&["--dry-run"]).command).expect("a dry run only reads");
	drop(server);
	store_access::guard(&parse(&["--force"]).command).expect("the server is stopped");
}

#[test]
fn a_restore_into_a_missing_data_dir_through_the_guard_makes_it_owner_only() {
	use std::os::unix::fs::PermissionsExt;
	let dir = tempfile::tempdir().expect("tempdir");
	let data = dir.path().join("data");
	let config_path = dir.path().join("mail.toml");
	std::fs::write(
		&config_path,
		format!(
			"hostname = \"mail.example.org\"\ndomains = [\"example.org\"]\ndata_dir = {:?}\n",
			data.display().to_string()
		),
	)
	.expect("write config");
	std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o600))
		.expect("chmod config");
	let path = config_path.to_str().expect("utf8 path");
	let command = Cli::try_parse_from(["epistle", "restore", "--config", path])
		.expect("arguments parse")
		.command;
	let lease = store_access::guard(&command).expect("the guard takes the lease");
	assert!(
		lease.is_some(),
		"a non-dry-run restore takes the store lease"
	);
	let config = Config::load(&config_path).expect("config");
	let entries = vec![(
		"data/accounts/alice/new/m1.eml".to_string(),
		0o644,
		b"Subject: hi\r\n\r\nbody".to_vec(),
	)];
	let archive = crate::cli::backup::tar_gz(&entries).expect("archive");
	let mut out = Vec::new();
	let mut status = Vec::new();
	let code = crate::cli::backup::run_restore_from(
		&config,
		&mut archive.as_slice(),
		None,
		true,
		false,
		None,
		&mut out,
		&mut status,
	);
	assert_eq!(
		code,
		ExitCode::SUCCESS,
		"{}",
		String::from_utf8_lossy(&status)
	);
	let mode = std::fs::metadata(&data)
		.expect("data dir")
		.permissions()
		.mode()
		& 0o777;
	assert_eq!(mode, 0o700, "the data directory is owner-only");
	drop(lease);
}
