//! `backup`, `verify` and `restore` with a recipient configured.

use super::*;
use crate::config::Config;

/// A data directory with one message, and a configuration that encrypts for
/// `recipient`.
fn server(root: &Path, recipient: Option<&Path>) -> Config {
	let data = root.join("data");
	std::fs::create_dir_all(data.join("accounts/alice/new")).expect("mkdir");
	std::fs::write(data.join("accounts/alice/new/m1.eml"), b"Subject: hi\r\n").expect("seed");
	let backup = recipient.map_or_else(String::new, |path| {
		format!("[backup]\nencrypt_to = \"{}\"\n", path.display())
	});
	toml::from_str(&format!(
		"hostname = \"mail.example.org\"\ndata_dir = \"{}\"\n{backup}",
		data.display()
	))
	.expect("config")
}

fn archive(config: &Config, encrypt_to: Option<&Path>) -> (ExitCode, Vec<u8>, String) {
	let (mut out, mut warnings) = (Vec::new(), Vec::new());
	let exit = crate::cli::backup::run_to(config, encrypt_to, &mut out, &mut warnings);
	(exit, out, String::from_utf8_lossy(&warnings).into_owned())
}

#[test]
fn a_configured_recipient_encrypts_and_the_identity_verifies_and_restores() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (identity, recipient) = pair(dir.path(), "key");
	let config = server(dir.path(), Some(&recipient));
	let (exit, sealed, warnings) = archive(&config, None);
	assert_eq!(exit, ExitCode::SUCCESS);
	assert!(sealed.starts_with(MAGIC), "the archive is not sealed");
	assert!(!warnings.contains("not encrypted"), "{warnings}");

	let identity = Identity::load(&identity).expect("identity");
	let mut report = Vec::new();
	assert_eq!(
		crate::cli::backup::verify(&sealed[..], Some(&identity), true, &mut report),
		ExitCode::SUCCESS
	);
	let report: serde_json::Value = serde_json::from_slice(&report).expect("json");
	assert_eq!(
		report,
		serde_json::json!({ "encrypted": true, "entries": 1, "database": false })
	);

	let restored = dir.path().join("restored/data");
	let target: Config = toml::from_str(&format!(
		"hostname = \"mail.example.org\"\ndata_dir = \"{}\"\n",
		restored.display()
	))
	.expect("config");
	let (mut out, mut status) = (Vec::new(), Vec::new());
	let (exit, _) = crate::cli::backup::run_restore_reporting_from(
		&target,
		&mut &sealed[..],
		Some(&identity),
		false,
		false,
		None,
		&mut out,
		&mut status,
	);
	assert_eq!(exit, ExitCode::SUCCESS);
	assert_eq!(
		std::fs::read(restored.join("accounts/alice/new/m1.eml")).expect("read"),
		b"Subject: hi\r\n"
	);
}

#[test]
fn a_cut_archive_fails_verification_and_restores_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (identity, recipient) = pair(dir.path(), "key");
	let config = server(dir.path(), Some(&recipient));
	let (_, sealed, _) = archive(&config, None);
	let cut = &sealed[..sealed.len() - 1];
	let identity = Identity::load(&identity).expect("identity");
	let mut report = Vec::new();
	assert_eq!(
		crate::cli::backup::verify(cut, Some(&identity), false, &mut report),
		ExitCode::FAILURE
	);
	assert!(report.is_empty());

	let restored = dir.path().join("restored/data");
	let target: Config = toml::from_str(&format!(
		"hostname = \"mail.example.org\"\ndata_dir = \"{}\"\n",
		restored.display()
	))
	.expect("config");
	let (mut out, mut status) = (Vec::new(), Vec::new());
	let (exit, _) = crate::cli::backup::run_restore_reporting_from(
		&target,
		&mut &cut[..],
		Some(&identity),
		false,
		false,
		None,
		&mut out,
		&mut status,
	);
	assert_eq!(exit, ExitCode::FAILURE);
	// The restore lock creates the directory; nothing may be written into it.
	let empty = std::fs::read_dir(&restored).map_or(true, |mut entries| entries.next().is_none());
	assert!(empty, "something was restored");
}

#[test]
fn the_flag_encrypts_without_a_setting() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (_, recipient) = pair(dir.path(), "key");
	let config = server(dir.path(), None);
	let (exit, sealed, _) = archive(&config, Some(&recipient));
	assert_eq!(exit, ExitCode::SUCCESS);
	assert!(sealed.starts_with(MAGIC));
}

#[test]
fn a_recipient_that_cannot_be_read_writes_no_archive() {
	let dir = tempfile::tempdir().expect("tempdir");
	let config = server(dir.path(), Some(&dir.path().join("missing.pub")));
	let (exit, written, _) = archive(&config, None);
	assert_eq!(exit, ExitCode::FAILURE);
	assert!(written.is_empty(), "an archive was written");
}

#[test]
fn verification_refuses_bytes_after_the_archive() {
	let dir = tempfile::tempdir().expect("tempdir");
	let config = server(dir.path(), None);
	let (_, plain, _) = archive(&config, None);
	let mut padded = plain;
	padded.extend_from_slice(b"trailing");
	let mut report = Vec::new();
	assert_eq!(
		crate::cli::backup::verify(&padded[..], None, false, &mut report),
		ExitCode::FAILURE
	);
	assert!(report.is_empty());
}

#[test]
fn verification_refuses_a_second_gzip_member_after_the_archive() {
	let dir = tempfile::tempdir().expect("tempdir");
	let config = server(dir.path(), None);
	let (_, plain, _) = archive(&config, None);
	let mut doubled = plain.clone();
	doubled.extend_from_slice(&plain);
	let mut report = Vec::new();
	assert_eq!(
		crate::cli::backup::verify(&doubled[..], None, false, &mut report),
		ExitCode::FAILURE
	);
	assert!(report.is_empty());
}

#[test]
fn without_a_recipient_the_archive_is_gzip_and_says_so_once() {
	let dir = tempfile::tempdir().expect("tempdir");
	let config = server(dir.path(), None);
	let (exit, plain, warnings) = archive(&config, None);
	assert_eq!(exit, ExitCode::SUCCESS);
	assert!(plain.starts_with(&[0x1f, 0x8b]));
	assert_eq!(
		warnings.matches("is not encrypted").count(),
		1,
		"{warnings}"
	);
	let mut report = Vec::new();
	assert_eq!(
		crate::cli::backup::verify(&plain[..], None, false, &mut report),
		ExitCode::SUCCESS
	);
	assert!(String::from_utf8_lossy(&report).contains("not encrypted"));
}

#[test]
fn verification_refuses_what_restore_would_refuse_under_the_same_cap() {
	use crate::cli::backup::gunzip::MAX_EXPANDED;
	use crate::cli::backup::verify::check_with_cap;
	let dir = tempfile::tempdir().expect("tempdir");
	let config = server(dir.path(), None);
	let (_, plain, _) = archive(&config, None);
	assert!(
		check_with_cap(&plain[..], None, 1024, usize::MAX, usize::MAX).is_err(),
		"an archive that expands past the cap must be refused"
	);
	assert!(check_with_cap(&plain[..], None, MAX_EXPANDED, usize::MAX, usize::MAX).is_ok());
}
