//! The config check of a split stack: the certificates configuration has to
//! name every domain of the domain state file.

use std::path::Path;

use super::check;
use crate::cli::init::certs_config;
use crate::cli::status::report::Level;
use crate::cli::status::test_support::ctx;
use crate::domain::state::{DomainsFile, HostedDomain};

/// A compose file that runs the certificates container, or one that does not.
fn stack(data_dir: &Path, split: bool) {
	let text = if split {
		r#"{"services":{"mail":{},"certs":{}}}"#
	} else {
		r#"{"services":{"mail":{}}}"#
	};
	std::fs::create_dir_all(data_dir.join("compose")).expect("compose dir");
	std::fs::write(crate::cli::init::compose_file_path(data_dir), text).expect("compose file");
}

/// A state file hosting `example.org` and `new.example`.
fn state(data_dir: &Path) {
	let file = DomainsFile {
		domains: vec![
			HostedDomain::new("example.org"),
			HostedDomain::new("new.example"),
		],
		..Default::default()
	};
	std::fs::write(
		crate::domain::state::path(data_dir),
		file.render().expect("render"),
	)
	.expect("state file");
}

/// The certificates configuration file, naming the domains of `list`.
fn certs_file(data_dir: &Path, list: &str) {
	std::fs::create_dir_all(certs_config::dir(data_dir)).expect("certs dir");
	std::fs::write(
		certs_config::file(data_dir),
		format!("domains = [{list}]\n"),
	)
	.expect("certs file");
}

#[tokio::test]
async fn a_split_stack_whose_certificates_file_lacks_a_hosted_domain_warns() {
	let dir = tempfile::tempdir().expect("tempdir");
	let ctx = ctx(dir.path(), "");
	let data_dir = ctx.config.as_ref().expect("config").data_dir.clone();
	stack(&data_dir, true);
	state(&data_dir);
	certs_file(&data_dir, "'example.org'");
	let report = check(&ctx).await;
	let item = report
		.items
		.iter()
		.find(|item| item.name == "certificates configuration")
		.expect("the certificates configuration item");
	assert_eq!(item.status, Level::Warn, "{item:?}");
	assert!(item.detail.contains("new.example"), "{}", item.detail);
	assert!(
		item.detail.contains("epistle stack update"),
		"{}",
		item.detail
	);
	assert!(!item.detail.contains("example.org"), "{}", item.detail);
}

#[tokio::test]
async fn a_split_stack_whose_certificates_file_names_every_hosted_domain_is_quiet() {
	let dir = tempfile::tempdir().expect("tempdir");
	let ctx = ctx(dir.path(), "");
	let data_dir = ctx.config.as_ref().expect("config").data_dir.clone();
	stack(&data_dir, true);
	state(&data_dir);
	certs_file(&data_dir, "'example.org', 'new.example'");
	let report = check(&ctx).await;
	assert!(
		report
			.items
			.iter()
			.all(|item| item.name != "certificates configuration"),
		"{report:?}"
	);
}

#[tokio::test]
async fn a_stack_without_the_certificates_container_has_no_such_item() {
	let dir = tempfile::tempdir().expect("tempdir");
	let ctx = ctx(dir.path(), "");
	let data_dir = ctx.config.as_ref().expect("config").data_dir.clone();
	stack(&data_dir, false);
	state(&data_dir);
	certs_file(&data_dir, "'example.org'");
	let report = check(&ctx).await;
	assert!(
		report
			.items
			.iter()
			.all(|item| item.name != "certificates configuration"),
		"{report:?}"
	);
}

/// The certificates configuration item of `report`, which has to exist.
fn certificates_item(
	report: &crate::cli::status::report::AreaReport,
) -> &crate::cli::status::report::Item {
	report
		.items
		.iter()
		.find(|item| item.name == "certificates configuration")
		.expect("the certificates configuration item")
}

#[tokio::test]
async fn a_certificates_file_that_cannot_be_read_warns_without_listing_domains_as_missing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let ctx = ctx(dir.path(), "");
	let data_dir = ctx.config.as_ref().expect("config").data_dir.clone();
	stack(&data_dir, true);
	state(&data_dir);
	// A directory where the file is: reading it fails, and the file names nothing.
	std::fs::create_dir_all(certs_config::file(&data_dir)).expect("unreadable certs file");
	let report = check(&ctx).await;
	let item = certificates_item(&report);
	assert_eq!(item.status, Level::Warn, "{item:?}");
	assert!(
		item.detail
			.contains(&certs_config::file(&data_dir).display().to_string()),
		"{}",
		item.detail
	);
	assert!(item.detail.contains("with sudo"), "{}", item.detail);
	assert!(!item.detail.contains("does not name"), "{}", item.detail);
}

#[tokio::test]
async fn a_state_file_that_cannot_be_read_warns_on_a_split_stack() {
	let dir = tempfile::tempdir().expect("tempdir");
	let ctx = ctx(dir.path(), "");
	let data_dir = ctx.config.as_ref().expect("config").data_dir.clone();
	stack(&data_dir, true);
	// A directory where the state file is: reading it fails.
	std::fs::create_dir_all(crate::domain::state::path(&data_dir)).expect("unreadable state");
	certs_file(&data_dir, "'example.org', 'new.example'");
	let report = check(&ctx).await;
	let item = certificates_item(&report);
	assert_eq!(item.status, Level::Warn, "{item:?}");
	assert!(
		item.detail
			.contains(&crate::domain::state::path(&data_dir).display().to_string()),
		"{}",
		item.detail
	);
	assert!(item.detail.contains("with sudo"), "{}", item.detail);
}

#[tokio::test]
async fn a_compose_file_that_is_not_json_warns_instead_of_staying_silent() {
	let dir = tempfile::tempdir().expect("tempdir");
	let ctx = ctx(dir.path(), "");
	let data_dir = ctx.config.as_ref().expect("config").data_dir.clone();
	stack(&data_dir, true);
	std::fs::write(
		crate::cli::init::compose_file_path(&data_dir),
		"services: [certs",
	)
	.expect("compose file");
	state(&data_dir);
	certs_file(&data_dir, "'example.org', 'new.example'");
	let report = check(&ctx).await;
	let item = certificates_item(&report);
	assert_eq!(item.status, Level::Warn, "{item:?}");
	assert!(item.detail.contains("compose.yaml"), "{}", item.detail);
}

#[tokio::test]
async fn a_missing_certificates_file_warns_naming_every_hosted_domain() {
	let dir = tempfile::tempdir().expect("tempdir");
	let ctx = ctx(dir.path(), "");
	let data_dir = ctx.config.as_ref().expect("config").data_dir.clone();
	stack(&data_dir, true);
	state(&data_dir);
	let report = check(&ctx).await;
	let item = certificates_item(&report);
	assert_eq!(item.status, Level::Warn, "{item:?}");
	assert!(
		item.detail.contains("example.org, new.example"),
		"{}",
		item.detail
	);
	assert!(item.detail.contains("does not name"), "{}", item.detail);
}

#[tokio::test]
async fn a_certificates_file_that_is_not_toml_names_nothing_and_warns_with_every_domain() {
	let dir = tempfile::tempdir().expect("tempdir");
	let ctx = ctx(dir.path(), "");
	let data_dir = ctx.config.as_ref().expect("config").data_dir.clone();
	stack(&data_dir, true);
	state(&data_dir);
	std::fs::create_dir_all(certs_config::dir(&data_dir)).expect("certs dir");
	std::fs::write(certs_config::file(&data_dir), "domains = [").expect("certs file");
	let report = check(&ctx).await;
	let item = certificates_item(&report);
	assert_eq!(item.status, Level::Warn, "{item:?}");
	assert!(
		item.detail.contains("example.org, new.example"),
		"{}",
		item.detail
	);
}

#[test]
fn a_certificates_check_that_did_not_finish_is_a_warning() {
	let item = super::super::certs_outcome::<()>(Err(())).expect("a warning, not silence");
	assert_eq!(item.status, Level::Warn, "{item:?}");
	assert_eq!(item.name, "certificates configuration");
	assert!(item.detail.contains("did not run"), "{}", item.detail);
	assert!(super::super::certs_outcome::<()>(Ok(None)).is_none());
}
