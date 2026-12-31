//! The key is checked along with the certificate, a refused renewal is named
//! and a stack is told about files it does not mount.

use std::path::Path;
use std::time::{Duration, SystemTime};

use super::evaluate;
use crate::cli::status::Ctx;
use crate::cli::status::dns_fake::FakeDns;
use crate::cli::status::report::Level;
use crate::cli::status::test_support::ctx;

/// A context whose `[tls]` pair is written in `dir`; with `foreign_key` the
/// key belongs to another certificate.
fn pair_ctx(dir: &Path, foreign_key: bool) -> Ctx {
	let generate = || {
		rcgen::generate_simple_self_signed(vec!["mail.example.org".into()]).expect("certificate")
	};
	let certified = generate();
	let key = if foreign_key {
		generate().signing_key.serialize_pem()
	} else {
		certified.signing_key.serialize_pem()
	};
	let (cert_path, key_path) = (dir.join("tls.pem"), dir.join("tls.key"));
	std::fs::write(&cert_path, certified.cert.pem()).expect("write cert");
	std::fs::write(&key_path, key).expect("write key");
	ctx(
		dir,
		&format!(
			"[tls]\ncert_file = {:?}\nkey_file = {:?}\n",
			cert_path.display().to_string(),
			key_path.display().to_string()
		),
	)
}

#[tokio::test]
async fn a_key_of_another_certificate_fails() {
	let dir = tempfile::tempdir().expect("tempdir");
	let ctx = pair_ctx(dir.path(), true);
	let before = SystemTime::now() - Duration::from_secs(120);
	for name in ["tls.pem", "tls.key"] {
		std::fs::File::options()
			.write(true)
			.open(dir.path().join(name))
			.and_then(|file| file.set_modified(before))
			.expect("age the file");
	}
	let report = evaluate(&ctx, &FakeDns::default()).await;
	assert_eq!(report.status, Level::Fail, "{report:?}");
	let item = report.items.iter().find(|item| item.name == "pair");
	assert!(
		item.is_some_and(|item| item.detail.starts_with("invalid TLS material")),
		"{report:?}"
	);
}

#[tokio::test]
async fn a_mismatch_just_written_is_a_warning() {
	let dir = tempfile::tempdir().expect("tempdir");
	let ctx = pair_ctx(dir.path(), true);
	let report = evaluate(&ctx, &FakeDns::default()).await;
	assert_eq!(report.status, Level::Warn, "{report:?}");
	let item = report.items.iter().find(|item| item.name == "pair");
	assert!(
		item.is_some_and(|item| item.status == Level::Warn),
		"{report:?}"
	);
}

#[tokio::test]
async fn an_unreadable_key_fails() {
	let dir = tempfile::tempdir().expect("tempdir");
	let ctx = pair_ctx(dir.path(), false);
	std::fs::remove_file(dir.path().join("tls.key")).expect("remove");
	let report = evaluate(&ctx, &FakeDns::default()).await;
	assert_eq!(report.status, Level::Fail, "{report:?}");
	let item = report.items.iter().find(|item| item.name == "pair");
	assert!(
		item.is_some_and(|item| item.detail.contains("tls.key")),
		"{report:?}"
	);
}

#[tokio::test]
async fn a_refusal_the_server_left_is_reported() {
	let dir = tempfile::tempdir().expect("tempdir");
	let ctx = pair_ctx(dir.path(), false);
	let data_dir = ctx.config.as_ref().expect("config").data_dir.clone();
	std::fs::write(
		crate::tls::watch::refusal_note(&data_dir),
		"cannot read /etc/certs/key.pem",
	)
	.expect("note");
	let report = evaluate(&ctx, &FakeDns::default()).await;
	assert_eq!(report.status, Level::Warn, "{report:?}");
	assert!(report.detail.contains("/etc/certs/key.pem"), "{report:?}");
}

#[tokio::test]
async fn a_service_without_volumes_is_told_about_the_pair() {
	let dir = tempfile::tempdir().expect("tempdir");
	let ctx = ctx(
		dir.path(),
		"[tls]\ncert_file = \"/var/lib/epistle/tls/tls.pem\"\nkey_file = \"/var/lib/epistle/tls/tls.key\"\n",
	);
	let data_dir = ctx.config.as_ref().expect("config").data_dir.clone();
	let compose = crate::cli::init::compose_file_path(&data_dir);
	std::fs::create_dir_all(compose.parent().expect("parent")).expect("directory");
	std::fs::write(&compose, r#"{"services":{"mail":{}}}"#).expect("compose");
	let report = evaluate(&ctx, &FakeDns::default()).await;
	let item = report.items.iter().find(|item| item.name == "mounts");
	assert!(
		item.is_some_and(|item| item.status == Level::Warn
			&& item.detail.contains("/var/lib/epistle/tls/tls.pem")
			&& item.detail.contains("/var/lib/epistle/tls/tls.key")),
		"{report:?}"
	);
}

#[tokio::test]
async fn a_stack_is_told_about_a_pair_it_does_not_mount() {
	let dir = tempfile::tempdir().expect("tempdir");
	let ctx = pair_ctx(dir.path(), false);
	let data_dir = ctx.config.as_ref().expect("config").data_dir.clone();
	let compose = crate::cli::init::compose_file_path(&data_dir);
	std::fs::create_dir_all(compose.parent().expect("parent")).expect("directory");
	std::fs::write(
		&compose,
		r#"{"services":{"mail":{"volumes":[{"target":"/var/lib/epistle"}]}}}"#,
	)
	.expect("compose");
	let report = evaluate(&ctx, &FakeDns::default()).await;
	let item = report.items.iter().find(|item| item.name == "mounts");
	assert!(
		item.is_some_and(|item| item.detail.contains("tls.key")),
		"{report:?}"
	);
}
