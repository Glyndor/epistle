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
