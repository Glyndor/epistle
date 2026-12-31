use super::base::run_with;

#[test]
fn webhook_set_writes_the_secret_sealed_when_encryption_is_on() {
	use std::os::unix::fs::PermissionsExt;
	let keys = tempfile::tempdir().expect("tempdir");
	let key = keys.path().join("server.key");
	std::fs::write(&key, crate::storage::generate_key_base64().expect("csprng")).expect("key");
	std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).expect("chmod");
	let storage = format!("[storage]\nencrypt_at_rest = true\nencryption_key_file = {key:?}\n");

	let run = run_with(
		&storage,
		&["set", "https://hooks.example/in", "--secret-stdin"],
		"hook-value\n",
		false,
	);

	assert!(run.result.is_ok(), "{}", run.status);
	assert!(run.after.contains("secret = \"enc:v1:"), "{}", run.after);
	assert!(!run.after.contains("hook-value"), "{}", run.after);
}

#[test]
fn webhook_set_keeps_a_sealed_secret_sealed_with_encryption_off() {
	use std::os::unix::fs::PermissionsExt;
	let keys = tempfile::tempdir().expect("tempdir");
	let key = keys.path().join("server.key");
	std::fs::write(&key, crate::storage::generate_key_base64().expect("csprng")).expect("key");
	std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).expect("chmod");
	let storage = format!("[storage]\nencrypt_at_rest = false\nencryption_key_file = {key:?}\n");
	let (_dir, file) = crate::cli::resource::test_config(&storage);
	let config = crate::config::Config::load(file.path()).expect("loads");
	let crypto = crate::storage::MessageCrypto::from_full_config(&config).expect("keys");
	let held = crate::config::sealed::seal(&crypto, "old-value").expect("seal");
	let extra = format!(
		"{storage}\
		 [webhook]\nurl = \"https://hooks.example/in\"\nsecret = \"{held}\"\n"
	);

	let run = run_with(
		&extra,
		&["set", "https://hooks.example/in", "--secret-stdin"],
		"new-value\n",
		false,
	);

	assert!(run.result.is_ok(), "{}", run.status);
	assert!(run.after.contains("secret = \"enc:v1:"), "{}", run.after);
	assert!(!run.after.contains(&held), "{}", run.after);
	assert!(!run.after.contains("new-value"), "{}", run.after);
}
