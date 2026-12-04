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

#[tokio::test]
async fn a_corrupt_helper_file_does_not_hide_a_static_account_named_like_a_uuid() {
	let dir = tempfile::tempdir().expect("tempdir");
	let ctx = ctx(dir.path(), UUID_NAMED);
	std::fs::write(dir.path().join("data/masked.json"), b"{").expect("masked.json");
	let report = check(&ctx).await;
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
}

#[tokio::test]
async fn a_dynamic_account_named_like_a_uuid_from_before_the_rule_is_listed() {
	let dir = tempfile::tempdir().expect("tempdir");
	let ctx = ctx(dir.path(), "");
	std::fs::write(
		dir.path().join("data/accounts.toml"),
		"[[accounts]]\nname = \"123e4567-e89b-42d3-a456-426614174000\"\naddresses = [\"old@example.org\"]\npassword_hash = \"$argon2id$x\"\n",
	)
	.expect("accounts.toml");
	let report = check(&ctx).await;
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
}
