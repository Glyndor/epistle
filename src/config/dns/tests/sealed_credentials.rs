use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use super::super::load_gcloud_account;
use crate::config::{Config, Storage, sealed};
use crate::storage::MessageCrypto;

const ACCOUNT: &str =
	r#"{"client_email":"robot@example.org","private_key":"not-a-real-key","project_id":"example"}"#;

fn private(path: &Path, content: &str) {
	std::fs::write(path, content).expect("write");
	std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("mode");
}

fn storage(dir: &Path, name: &str) -> Storage {
	let key = dir.join(name);
	private(
		&key,
		&crate::storage::generate_key_base64().expect("csprng"),
	);
	Storage {
		encrypt_at_rest: true,
		encryption_key_file: Some(key),
		..Default::default()
	}
}

/// The account sealed under the key of `storage`.
fn sealed_account(storage: &Storage) -> String {
	let crypto = MessageCrypto::from_config(Some(storage)).expect("key");
	sealed::seal(&crypto, ACCOUNT).expect("seal")
}

#[test]
fn a_sealed_account_file_opens_with_the_configured_key_only() {
	let dir = tempfile::tempdir().expect("tempdir");
	let root = dir.path().canonicalize().expect("canonical");
	let ours = storage(&root, "server.key");
	let config = root.join("mail.toml");
	private(
		&config,
		&format!(
			"hostname = \"mail.example.org\"\ndata_dir = {root:?}\n\
			 domains = [\"example.org\"]\n[storage]\nencrypt_at_rest = true\n\
			 encryption_key_file = {:?}\n",
			root.join("server.key")
		),
	);
	Config::load(&config).expect("valid config");
	let file = root.join("account.json");

	private(&file, &sealed_account(&ours));
	assert!(load_gcloud_account(&file).is_some());

	private(&file, &sealed_account(&storage(&root, "other.key")));
	assert!(load_gcloud_account(&file).is_none());
}

#[test]
fn a_fifo_or_an_oversized_account_file_is_not_read() {
	let dir = tempfile::tempdir().expect("tempdir");
	let fifo = dir.path().join("fifo");
	let made = std::process::Command::new("mkfifo")
		.arg(&fifo)
		.status()
		.expect("mkfifo");
	assert!(made.success());
	assert!(load_gcloud_account(&fifo).is_none());

	let large = dir.path().join("large");
	private(&large, &format!("{ACCOUNT}{}", " ".repeat(64 * 1024)));
	assert!(load_gcloud_account(&large).is_none());
}
