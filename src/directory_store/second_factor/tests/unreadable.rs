//! A second-factor file that cannot be read is refused, and its text names no
//! value.

use std::os::unix::fs::PermissionsExt;

use crate::directory_store::issue_recovery_codes;
use crate::directory_store::second_factor::{FILE_NAME, FactorLedger};

#[test]
fn an_unreadable_second_factor_file_is_refused_without_its_value() {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::write(dir.path().join(FILE_NAME), "{ not toml secret-code").expect("write");
	let error = match FactorLedger::new(dir.path()).check() {
		Err(error) => error,
		Ok(()) => panic!("an unreadable file is refused"),
	};
	assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
	let message = error.to_string();
	assert!(
		message.starts_with("second_factor.toml cannot be parsed at line 1, column "),
		"{message}"
	);
	assert!(!message.contains("secret-code"), "{message}");
}

#[test]
fn new_codes_for_a_secret_that_cannot_be_opened_say_the_key_is_missing() {
	let data = tempfile::tempdir().expect("data");
	let keys = tempfile::tempdir().expect("keys");
	let sealed_under = |name: &str| {
		let path = keys.path().join(name);
		std::fs::write(
			&path,
			crate::storage::generate_key_base64().expect("csprng"),
		)
		.expect("key");
		std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
		let storage = crate::config::Storage {
			encrypt_at_rest: true,
			encryption_key_file: Some(path),
			..crate::config::Storage::default()
		};
		super::open(data.path()).with_crypto(
			crate::storage::MessageCrypto::from_config(Some(&storage)).expect("crypto"),
		)
	};
	let first = sealed_under("first.key");
	super::add_bob(&first);
	first
		.activate_totp_if(
			"bob",
			super::secret(),
			1,
			issue_recovery_codes().expect("codes"),
			|_| true,
		)
		.expect("activate");
	let before = std::fs::read(data.path().join(FILE_NAME)).expect("records");

	let refused = sealed_under("other.key").replace_recovery_codes_if(
		"bob",
		issue_recovery_codes().expect("codes"),
		|_| true,
	);

	let message = refused.expect_err("refused").to_string();
	assert!(
		message.contains("key that sealed it is missing"),
		"{message}"
	);
	assert_eq!(
		std::fs::read(data.path().join(FILE_NAME)).expect("records"),
		before
	);
}
