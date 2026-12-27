//! A link in the data directory to a file the service may not read stops the
//! start, and nothing of that file's content reaches the error.
//!
//! A test cannot make a file of root here (it runs as the owner), so the file
//! the service may not read is one this user owns and cannot read: mode 0000.
//! That is the same refusal from the kernel that a file of root gives the
//! service's identity, and the test does not check the owner.

use std::os::unix::fs::{PermissionsExt, symlink};

use super::*;

const SECRET: &str = "root-only-content-5e21";

#[test]
fn a_link_in_the_data_dir_to_an_unreadable_file_stops_the_start_and_quotes_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let target = dir.path().join("elsewhere.toml");
	std::fs::write(
		&target,
		format!("secret = \"{SECRET}\"\nthis is = not toml [\n"),
	)
	.expect("target");
	std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o000)).expect("mode");
	symlink(&target, dir.path().join("domains.toml")).expect("link");
	let path = dir.path().join("epistle.toml");
	std::fs::write(
		&path,
		format!(
			"hostname = \"mail.example.org\"\ndata_dir = {:?}\n",
			dir.path().canonicalize().expect("canonical")
		),
	)
	.expect("config");
	std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("mode");

	let error = Config::load(&path)
		.expect_err("the start stops")
		.to_string();

	assert!(!error.contains(SECRET), "{error}");
	assert!(!error.contains("this is = not toml"), "{error}");
	// Let the directory be removed.
	std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).expect("mode");
}
