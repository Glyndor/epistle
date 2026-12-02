//! The `account purge-trace` handler, on fixture data directories.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use super::run;

/// A `mail.toml` with `data_dir = <dir>/data`, and the data directory.
fn config(dir: &Path, extra: &str) -> (PathBuf, PathBuf) {
	let data = dir.join("data");
	std::fs::create_dir_all(&data).expect("data dir");
	let path = dir.join("mail.toml");
	let text = format!(
		"hostname = \"mail.example.org\"\ndomains = [\"example.org\"]\ndata_dir = {:?}\n{extra}\n",
		data.display().to_string()
	);
	std::fs::write(&path, text).expect("write config");
	std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))
		.expect("chmod config");
	(path, data)
}

fn leave(data: &Path, name: &str) {
	let mailbox = data.join("accounts").join(name);
	std::fs::create_dir_all(&mailbox).expect("mailbox");
	std::fs::write(mailbox.join("message"), b"x").expect("message");
}

fn json(out: &[u8]) -> serde_json::Value {
	serde_json::from_slice(out).expect("json")
}

#[test]
fn a_name_with_a_trace_is_purged_with_yes() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (path, data) = config(dir.path(), "");
	leave(&data, "bob");
	let mut out = Vec::new();
	assert_eq!(run(&path, "bob", true, &mut out, true), ExitCode::SUCCESS);
	let value = json(&out);
	assert_eq!(value["result"], "saved");
	assert_eq!(value["removed"][0], "accounts/bob");
	assert!(!data.join("accounts/bob").exists());
}

#[test]
fn a_name_with_nothing_on_disk_changes_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (path, _) = config(dir.path(), "");
	let mut out = Vec::new();
	assert_eq!(run(&path, "bob", true, &mut out, true), ExitCode::SUCCESS);
	assert_eq!(json(&out)["result"], "unchanged");
}

#[test]
fn a_name_an_account_holds_is_never_purged() {
	let dir = tempfile::tempdir().expect("tempdir");
	let extra = "[[accounts]]\nname = \"alice\"\naddresses = [\"alice@example.org\"]\n";
	let (path, data) = config(dir.path(), extra);
	leave(&data, "alice");
	let mut out = Vec::new();
	assert_eq!(
		run(&path, "alice", true, &mut out, false),
		ExitCode::from(crate::cli::exit::POLICY)
	);
	assert!(data.join("accounts/alice/message").exists());
}

#[test]
fn a_name_that_cannot_be_a_directory_is_refused() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (path, data) = config(dir.path(), "");
	leave(&data, "bob");
	for name in ["", ".", "..", "a/b", "/etc"] {
		let mut out = Vec::new();
		assert_eq!(
			run(&path, name, true, &mut out, false),
			ExitCode::from(crate::cli::exit::REFUSED),
			"{name:?}"
		);
	}
	assert!(data.join("accounts/bob/message").exists());
}

#[test]
fn an_external_spelling_is_purged_as_written() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (path, data) = config(dir.path(), "");
	leave(&data, "J_Smith");
	leave(&data, "john.doe");
	let mut out = Vec::new();
	assert_eq!(
		run(&path, "J_Smith", true, &mut out, true),
		ExitCode::SUCCESS
	);
	assert!(!data.join("accounts/J_Smith").exists());
	assert!(data.join("accounts/john.doe/message").exists());
	assert_eq!(
		run(&path, "john.doe", true, &mut Vec::new(), true),
		ExitCode::SUCCESS
	);
}
