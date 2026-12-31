use crate::cli::backup::collect::warn_externally_referenced;
use crate::config::Config;

#[test]
fn a_backup_of_sealed_credentials_says_a_restore_needs_the_key() {
	use std::os::unix::fs::PermissionsExt;
	let dir = tempfile::tempdir().expect("tempdir");
	let key = dir.path().join("server.key");
	std::fs::write(&key, crate::storage::generate_key_base64().expect("csprng")).expect("key");
	std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).expect("chmod");
	let storage = crate::config::Storage {
		encrypt_at_rest: true,
		encryption_key_file: Some(key.clone()),
		..crate::config::Storage::default()
	};
	let crypto = crate::storage::MessageCrypto::from_config(Some(&storage)).expect("keys");
	let hook = crate::config::sealed::seal(&crypto, "hook-value").expect("seal");
	let path = dir.path().join("mail.toml");
	std::fs::write(
		&path,
		format!(
			"hostname = \"mail.example.org\"\ndata_dir = {:?}\n\
			 [storage]\nencryption_key_file = {key:?}\n\
			 [webhook]\nurl = \"https://hooks.example/in\"\nsecret = \"{hook}\"\n",
			dir.path().join("data")
		),
	)
	.expect("config");
	std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
	let config = Config::load(&path).expect("loads");
	let mut warnings = Vec::new();

	warn_externally_referenced(&config, &0, &mut warnings);

	let warnings = String::from_utf8(warnings).expect("utf8");
	assert!(warnings.contains("a restore needs both"), "{warnings}");
	assert!(warnings.contains("webhook.secret"), "{warnings}");
	assert!(!warnings.contains("hook-value"), "{warnings}");
}
