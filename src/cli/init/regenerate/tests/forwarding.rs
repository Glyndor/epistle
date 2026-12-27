//! The DNS credential read back from an existing compose file, and the
//! refusal of a configuration that cannot be read when the file is
//! regenerated.

use super::*;
use crate::cli::init::apply::listeners_to_write;
use crate::cli::init::compose::{render_for, stack_answers};

/// A variable a `[dns]` entry reads its key from is forwarded like the token,
/// and it is not read back as the token: the key list is what tells them
/// apart.
#[test]
fn a_key_variable_is_not_read_back_as_the_token() {
	let service = serde_json::json!({
		"environment": { "EPI_AWS_SECRET": "${EPI_AWS_SECRET}" }
	});
	let data_dir = Path::new("/var/lib/epistle");
	let config_dir = Path::new("/etc/epistle");
	let keys = ["EPI_AWS_SECRET".to_string()];
	let found = dns_forwarding(&service, config_dir, data_dir, &keys);
	assert!(
		found.and_then(|dns| dns.token_env).is_none(),
		"a key variable is not the token"
	);
	let found = dns_forwarding(&service, config_dir, data_dir, &[]);
	assert_eq!(
		found.and_then(|dns| dns.token_env).as_deref(),
		Some("EPI_AWS_SECRET"),
		"without the key list the same variable reads as the token"
	);
}

/// A configuration that cannot be parsed stops the regeneration: the error
/// names its path, and no compose text comes out.
#[test]
fn an_unparseable_configuration_refuses_the_regeneration() {
	let dir = tempfile::tempdir().expect("tempdir");
	let config_path = dir.path().join("mail.toml");
	std::fs::write(&config_path, "hostname = 'mail.example.org'\n").expect("config");
	let mut answers = stack_answers();
	answers.config_path = config_path.clone();
	let written = render_for(&answers, answers.services.database).expect("render");
	std::fs::write(&config_path, "hostname = [\n").expect("broken config");
	let listeners = listeners_to_write(&answers).expect("listeners");
	let error = regenerate(&answers.data_dir, &listeners, &written)
		.expect_err("an unparseable configuration is refused");
	assert!(
		error.contains(&format!("cannot read {}", config_path.display())),
		"{error}"
	);
}
