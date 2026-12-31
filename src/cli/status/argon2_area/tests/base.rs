//! The `argon2` area shows the configured cost and never warns or fails.

use super::{Level, check, summary};
use crate::cli::status::test_support::ctx;
use crate::smtp::auth::cost::Argon2Cost;

#[tokio::test]
async fn the_defaults_are_shown_as_informational() {
	let dir = tempfile::tempdir().expect("tempdir");
	let report = check(&ctx(dir.path(), "")).await;
	assert_eq!(report.status, Level::Ok, "{report:?}");
	assert!(
		report.detail.contains("m=19456 KiB, t=2, p=1"),
		"{}",
		report.detail
	);
}

#[test]
fn every_parameter_is_listed() {
	let report = summary(Argon2Cost {
		memory_kib: 65_536,
		iterations: 3,
		parallelism: 2,
	});
	assert_eq!(report.status, Level::Ok, "{report:?}");
	assert!(
		report.detail.contains("m=65536 KiB, t=3, p=2"),
		"{}",
		report.detail
	);
	assert!(report.detail.contains("accounts.toml"), "{}", report.detail);
	let shown: Vec<_> = report
		.items
		.iter()
		.map(|item| (item.name.as_str(), item.detail.as_str()))
		.collect();
	assert_eq!(
		shown,
		[
			("memory", "65536 KiB (64 MiB)"),
			("iterations", "3"),
			("parallelism", "2")
		]
	);
}

#[tokio::test]
async fn an_unreadable_configuration_is_reported_not_guessed() {
	let dir = tempfile::tempdir().expect("tempdir");
	let report = check(&ctx(dir.path(), "this is not toml")).await;
	assert_eq!(report.status, Level::Fail, "{report:?}");
}
