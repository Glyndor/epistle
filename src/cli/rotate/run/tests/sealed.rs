//! Rotation of secrets sealed under the storage key.

use std::process::ExitCode;

use crate::config::Config;
use crate::config::sealed::{is_sealed, seal};
use crate::storage::MessageCrypto;

use super::checks::rotated_once;
use super::fixture::{Server, run, server};

const NOW: u64 = 1_900_000_000;

/// Turn `encrypt_at_rest` on for `server`, with a key in `dir`.
fn encrypt_at_rest(server: &Server, dir: &std::path::Path) {
	use std::os::unix::fs::PermissionsExt;
	let key = dir.join("storage.key");
	std::fs::write(&key, crate::storage::generate_key_base64().expect("csprng")).expect("key");
	std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).expect("chmod");
	let text = std::fs::read_to_string(&server.config).expect("config");
	std::fs::write(
		&server.config,
		format!("{text}\n[storage]\nencrypt_at_rest = true\nencryption_key_file = {key:?}\n"),
	)
	.expect("config");
}

/// The value the file of `server` writes after `key =` in its `table`.
fn written(server: &Server, table: &str, key: &str) -> String {
	let document: toml_edit::DocumentMut = std::fs::read_to_string(&server.config)
		.expect("config")
		.parse()
		.expect("toml");
	let table = match table {
		"srs_domain" => document["srs_domain"]
			.as_array_of_tables()
			.and_then(|tables| tables.iter().next())
			.expect("srs_domain"),
		name => document[name].as_table().expect("table"),
	};
	table[key].as_str().expect("string").to_string()
}

#[test]
fn rotation_writes_the_new_secrets_and_the_previous_one_sealed() {
	let server = server();
	let dir = tempfile::tempdir().expect("tempdir");
	encrypt_at_rest(&server, dir.path());

	let ran = run(&server.config, NOW);

	assert_eq!(ran.code, ExitCode::SUCCESS, "{}", ran.status);
	// The loaded values are the handed ones and `previous_secret` the old one.
	rotated_once(&server, &ran.out);
	for (table, key) in [
		("webhook", "secret"),
		("srs_domain", "secret"),
		("srs_domain", "previous_secret"),
	] {
		let value = written(&server, table, key);
		assert!(is_sealed(&value), "{table}.{key}: {value}");
	}
}

#[test]
fn a_secret_already_sealed_becomes_previous_secret_byte_for_byte() {
	let server = server();
	let dir = tempfile::tempdir().expect("tempdir");
	encrypt_at_rest(&server, dir.path());
	let config = Config::load(&server.config).expect("config");
	let crypto = MessageCrypto::from_full_config(&config).expect("keys");
	let webhook = seal(&crypto, &server.webhook).expect("seal");
	let srs = seal(&crypto, &server.srs).expect("seal");
	let text = std::fs::read_to_string(&server.config)
		.expect("config")
		.replace(&server.webhook, &webhook)
		.replace(&server.srs, &srs);
	std::fs::write(&server.config, text).expect("config");

	let ran = run(&server.config, NOW);

	assert_eq!(ran.code, ExitCode::SUCCESS, "{}", ran.status);
	rotated_once(&server, &ran.out);
	assert_eq!(written(&server, "srs_domain", "previous_secret"), srs);
	assert!(is_sealed(&written(&server, "webhook", "secret")));
	assert!(is_sealed(&written(&server, "srs_domain", "secret")));
}
