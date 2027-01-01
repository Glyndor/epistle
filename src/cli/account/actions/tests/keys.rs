//! The line `account keys add` and `account keys remove` write.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde_json::Value;

use crate::cli::account::KeysArgs;
use crate::cli::account::keys::{KeysSubcommand, run};
use crate::directory_store::public_keys::fixtures::openpgp;
use crate::storage::audit_log::{AuditLog, scoped};
use crate::test_support::accounts::store;

/// A data directory with `alice` and the configuration that names it.
fn server() -> (tempfile::TempDir, PathBuf) {
	let dir = tempfile::tempdir().expect("tempdir");
	store(dir.path(), &["alice"]);
	let config = dir.path().join("config.toml");
	std::fs::write(
		&config,
		format!(
			"hostname = \"mail.example.org\"\ndata_dir = {:?}\ndomains = [\"example.org\"]\n",
			dir.path()
		),
	)
	.expect("config");
	std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).expect("mode");
	(dir, config)
}

fn keys(config: &Path, action: KeysSubcommand) -> ExitCode {
	run(KeysArgs { action }, config, false, &mut Vec::new())
}

fn add(config: &Path, content: &[u8]) -> ExitCode {
	let file = config.with_file_name("key");
	std::fs::write(&file, content).expect("key file");
	keys(
		config,
		KeysSubcommand::Add {
			name: "alice".to_string(),
			file,
		},
	)
}

fn written(data_dir: &Path) -> Vec<Value> {
	let Ok(files) = std::fs::read_dir(data_dir.join("audit")) else {
		return Vec::new();
	};
	let text: String = files
		.map(|file| std::fs::read_to_string(file.expect("entry").path()).expect("read"))
		.collect();
	text.lines()
		.map(|line| serde_json::from_str(line).expect("a line of JSON"))
		.collect()
}

#[test]
fn adding_and_removing_a_key_write_one_line_each_with_no_key_in_it() {
	let (dir, config) = server();
	let _log = scoped(Some(AuditLog::new(dir.path())));
	let added = add(&config, &openpgp(1, &["Alice <alice@example.org>"]));
	assert_eq!(added, ExitCode::SUCCESS);

	let accounts = store(dir.path(), &[]);
	let fingerprint = accounts.public_keys("alice").expect("keys")[0]
		.fingerprint
		.clone();
	let removed = keys(
		&config,
		KeysSubcommand::Remove {
			name: "alice".to_string(),
			fingerprint: fingerprint.clone(),
		},
	);
	assert_eq!(removed, ExitCode::SUCCESS);

	let lines = written(dir.path());
	assert_eq!(lines.len(), 2, "{lines:?}");
	// Derived after the writes: another test of the process may install the key.
	let account = crate::log_id::of(&accounts.account_id("alice").expect("an identifier"));
	for (line, event) in lines.iter().zip(["public_key.added", "public_key.removed"]) {
		assert_eq!(line["event"], event, "{line}");
		assert_eq!(line["account"], account.as_str(), "{line}");
		assert_eq!(line["source"], "cli", "{line}");
		let text = line.to_string().to_ascii_lowercase();
		assert!(!text.contains(&fingerprint.to_ascii_lowercase()), "{line}");
		assert!(!text.contains("alice"), "{line}");
	}
}

#[test]
fn a_refused_key_writes_no_line() {
	let (dir, config) = server();
	let _log = scoped(Some(AuditLog::new(dir.path())));
	assert_ne!(add(&config, b"not a certificate"), ExitCode::SUCCESS);
	assert_eq!(written(dir.path()), Vec::<Value>::new());
}
