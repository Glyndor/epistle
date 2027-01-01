use super::Backup;

#[test]
fn no_table_means_no_recipient_and_that_is_valid() {
	let backup: Backup = toml::from_str("").expect("parse");
	assert!(backup.encrypt_to.is_none());
	assert!(backup.validate().is_ok());
}

#[test]
fn a_recipient_has_to_name_a_file() {
	let backup: Backup = toml::from_str("encrypt_to = \"\"").expect("parse");
	assert!(backup.validate().is_err());
	let backup: Backup = toml::from_str("encrypt_to = \"/etc/epistle/backup.pub\"").expect("parse");
	assert!(backup.validate().is_ok());
}

#[test]
fn an_unknown_key_is_refused() {
	assert!(toml::from_str::<Backup>("encrypt = \"x\"").is_err());
}

#[test]
fn an_empty_recipient_is_refused_when_the_file_is_loaded() {
	use std::os::unix::fs::PermissionsExt;

	let dir = tempfile::tempdir().expect("tempdir");
	let path = dir.path().join("mail.toml");
	let text = format!(
		"hostname = \"mail.example.org\"\ndata_dir = {:?}\n[backup]\nencrypt_to = \"\"\n",
		dir.path().join("data")
	);
	std::fs::write(&path, text).expect("write");
	std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("mode");
	let error = crate::config::Config::load(&path)
		.expect_err("refused")
		.to_string();
	assert!(error.contains("encrypt_to must name a file"), "{error}");
}
