//! The `argon2` area shows the cost in force and never warns or fails.

use super::{Level, check};
use crate::cli::status::test_support::ctx;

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
	let shown: Vec<_> = report
		.items
		.iter()
		.map(|item| (item.name.as_str(), item.detail.as_str()))
		.collect();
	assert_eq!(
		shown,
		[
			("memory", "19456 KiB (19 MiB)"),
			("iterations", "2"),
			("parallelism", "1")
		]
	);
}

#[tokio::test]
async fn a_raised_cost_is_shown() {
	let dir = tempfile::tempdir().expect("tempdir");
	let extra =
		"[auth]\nargon2_memory_kib = 65536\nargon2_iterations = 3\nargon2_parallelism = 2\n";
	let report = check(&ctx(dir.path(), extra)).await;
	assert_eq!(report.status, Level::Ok, "{report:?}");
	assert!(
		report.detail.contains("m=65536 KiB, t=3, p=2"),
		"{}",
		report.detail
	);
}

#[tokio::test]
async fn an_unreadable_configuration_is_reported_not_guessed() {
	let dir = tempfile::tempdir().expect("tempdir");
	let report = check(&ctx(dir.path(), "this is not toml")).await;
	assert_eq!(report.status, Level::Fail, "{report:?}");
}
