//! A run that fails halfway reports what it had already written.

use super::super::helpers::answers::answers_minimal;
use super::*;

#[test]
fn apply_partial_failure_renders_what_was_written() {
	// Force a failure after the keys have been written: create a
	// regular file where the config parent must be a directory. The
	// apply phase must surface every step that completed before the
	// failure, so the operator can see what is already on disk.
	let dir = tempfile::tempdir().expect("tempdir");
	let blocker = dir.path().join("etc");
	std::fs::write(&blocker, b"not a directory").expect("blocker");
	let config_path = blocker.join("mail.toml");
	let data_dir = dir.path().join("data");
	let mut answers = answers_minimal();
	answers.data_dir = data_dir.clone();
	answers.config_path = config_path.clone();
	let outcome = apply(&answers);
	let error = outcome
		.error
		.expect("apply must surface the error after partial progress");
	assert!(
		matches!(
			error,
			ApplyError::ConfigRead(_, _) | ApplyError::ConfigWrite(_, _)
		),
		"unexpected error variant: {error:?}"
	);
	let s1 = data_dir.join("keys/s1.pem");
	assert!(
		s1.exists(),
		"the keys that ran before the failure must be on disk"
	);
	assert!(
		outcome
			.report
			.steps
			.iter()
			.any(|s| matches!(s, ReportStep::Wrote(p) if p == &s1)),
		"partial report must list the keys that completed; got {:?}",
		outcome.report.steps
	);
}

#[cfg(unix)]
#[test]
fn secrets_left_in_the_clear_are_part_of_the_report() {
	use std::os::unix::fs::PermissionsExt;
	// Encryption at rest is on and its key is in a variable this process does
	// not have, so nothing can be sealed.
	let dir = tempfile::tempdir().expect("tempdir");
	let config_path = dir.path().join("mail.toml");
	let data_dir = dir.path().join("data");
	std::fs::write(
		&config_path,
		format!(
			"hostname = \"mail.example.org\"\ndata_dir = {data_dir:?}\n\
			 domains = [\"example.org\"]\n[storage]\nencrypt_at_rest = true\n\
			 encryption_key_env = \"EPISTLE_TEST_UNSET_STORAGE_KEY\"\n"
		),
	)
	.expect("config");
	std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
	let mut answers = answers_minimal();
	answers.data_dir = data_dir;
	answers.config_path = config_path;

	let outcome = apply(&answers);

	assert!(
		outcome.report.steps.iter().any(|step| matches!(
			step,
			ReportStep::Skipped { name, .. } if name == "sealing the new secrets"
		)),
		"{:?} {:?}",
		outcome.report.steps,
		outcome.error
	);
}

#[cfg(unix)]
#[test]
fn a_new_token_written_over_a_plain_one_is_sealed() {
	use std::os::unix::fs::PermissionsExt;
	// Encryption at rest is on, with its key in a file, and the configuration
	// holds the old DNS token in the clear. A run with a new token must seal
	// the new one.
	let dir = tempfile::tempdir().expect("tempdir");
	let config_path = dir.path().join("mail.toml");
	let data_dir = dir.path().join("data");
	let key_path = dir.path().join("server.key");
	std::fs::write(
		&key_path,
		crate::storage::generate_key_base64().expect("csprng"),
	)
	.expect("key");
	std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
	std::fs::write(
		&config_path,
		format!(
			"hostname = \"mail.example.org\"\ndata_dir = {data_dir:?}\n\
			 domains = [\"example.org\"]\n\
			 [storage]\nencrypt_at_rest = true\nencryption_key_file = {key_path:?}\n\
			 [dns]\nprovider = \"cloudflare\"\nzone = \"example.org\"\n\
			 token = \"old-token-value\"\n"
		),
	)
	.expect("config");
	std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
	let mut answers = answers_minimal();
	answers.mode = crate::cli::init::answers::Mode::Automatic;
	answers.dns = Some(crate::cli::init::answers::DnsAnswers {
		provider: "cloudflare".to_string(),
		zone: "example.org".to_string(),
		token: Some("new-token-value".to_string()),
		token_file: None,
		token_env: None,
	});
	answers.data_dir = data_dir;
	answers.config_path = config_path.clone();

	let outcome = apply(&answers);

	assert!(outcome.error.is_none(), "apply failed: {:?}", outcome.error);
	let text = std::fs::read_to_string(&config_path).expect("read config");
	assert!(
		!text.contains("new-token-value"),
		"the new token is in the clear: {text}"
	);
	let value: toml::Value = toml::from_str(&text).expect("parse");
	let token = value["dns"]["token"].as_str().expect("token");
	assert!(crate::config::sealed::is_sealed(token), "{text}");
}
