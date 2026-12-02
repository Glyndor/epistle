//! An account already named like a UUID is listed, not refused.

use super::check;
use crate::cli::status::report::Level;
use crate::cli::status::test_support::ctx;

const UUID_NAMED: &str = "[[accounts]]\nname = \"123e4567-e89b-42d3-a456-426614174000\"\naddresses = [\"ana@example.org\"]\n";

#[tokio::test]
async fn an_account_named_like_a_uuid_is_a_warning_and_the_config_still_loads() {
	let dir = tempfile::tempdir().expect("tempdir");
	let ctx = ctx(dir.path(), UUID_NAMED);
	let report = check(&ctx).await;
	assert_eq!(report.status, Level::Warn, "{report:?}");
	let item = report
		.items
		.iter()
		.find(|item| item.name == "account names")
		.expect("account names item");
	assert_eq!(item.status, Level::Warn);
	assert!(
		item.detail.contains("123e4567-e89b-42d3-a456-426614174000"),
		"{}",
		item.detail
	);
	assert!(report.detail.contains("loads"), "{}", report.detail);
}

#[tokio::test]
async fn ordinary_names_add_no_account_names_item() {
	let dir = tempfile::tempdir().expect("tempdir");
	let ctx = ctx(
		dir.path(),
		"[[accounts]]\nname = \"ana\"\naddresses = [\"ana@example.org\"]\n",
	);
	let report = check(&ctx).await;
	assert!(
		report.items.iter().all(|item| item.name != "account names"),
		"{report:?}"
	);
}
