//! A removed account takes the refresh tokens granted to it, and the retention
//! rules written for it alone, along.

use serde_json::{Value, json};

use super::base::{add_account, seed, store_and_spool};
use super::*;
use crate::directory_store::AccountId;
use crate::evidence::policy::{self, Mode, Policy, Rule, Scope};

/// A record of the refresh store. The identifier of its family goes in the
/// sibling file, not in the record.
pub(super) fn record(family: &str, account: &str) -> Value {
	json!({
		"family": family,
		"account": account,
		"scope": "read",
		"credential": "sha256:x",
		"expires_at": 4_000_000_000u64,
		"rotated": false,
	})
}

/// Write the store and, for the families that have one, the sibling that maps
/// each to the identifier of its account.
pub(super) fn write_tokens(dir: &std::path::Path, records: &[(&str, Value, Option<AccountId>)]) {
	let tokens: serde_json::Map<String, Value> = records
		.iter()
		.map(|(key, record, _)| (key.to_string(), record.clone()))
		.collect();
	std::fs::write(
		dir.join("oauth_refresh.json"),
		serde_json::to_vec(&json!({ "tokens": tokens })).expect("json"),
	)
	.expect("write tokens");
	let families: serde_json::Map<String, Value> = records
		.iter()
		.filter_map(|(_, record, id)| {
			let id = (*id)?;
			Some((
				record["family"].as_str().expect("family").to_string(),
				Value::String(id.to_string()),
			))
		})
		.collect();
	if !families.is_empty() {
		std::fs::write(
			dir.join("oauth_refresh_ids.json"),
			serde_json::to_vec(&json!({ "families": families })).expect("json"),
		)
		.expect("write ids");
	}
}

fn ids_left(dir: &std::path::Path) -> Vec<String> {
	let Ok(text) = std::fs::read_to_string(dir.join("oauth_refresh_ids.json")) else {
		return Vec::new();
	};
	let ids: Value = serde_json::from_str(&text).expect("json");
	let mut left: Vec<String> = ids["families"]
		.as_object()
		.expect("families")
		.keys()
		.cloned()
		.collect();
	left.sort();
	left
}

fn families_left(dir: &std::path::Path) -> Vec<String> {
	let text = std::fs::read_to_string(dir.join("oauth_refresh.json")).expect("read tokens");
	let store: Value = serde_json::from_str(&text).expect("json");
	let mut left: Vec<String> = store["tokens"]
		.as_object()
		.expect("tokens")
		.values()
		.map(|record| record["family"].as_str().expect("family").to_string())
		.collect();
	left.sort();
	left
}

#[tokio::test]
async fn every_refresh_family_of_a_removed_account_is_deleted_by_name_and_by_identifier() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, spool) = store_and_spool(dir.path());
	seed(dir.path(), &store, &spool, "dora");
	add_account(&store, "erin", "erin@example.org");
	let dora = store.account_id("dora").expect("dora has an identifier");
	let erin = store.account_id("erin").expect("erin has an identifier");
	write_tokens(
		dir.path(),
		&[
			("a", record("by-name", "dora"), None),
			("b", record("by-name-and-id", "dora"), Some(dora)),
			(
				"c",
				record("by-id-only", "dora-before-a-rename"),
				Some(dora),
			),
			("d", record("erin-bound", "erin"), Some(erin)),
			("e", record("erin-legacy", "erin"), None),
		],
	);

	remove_account(&store, &spool, dir.path(), "dora", QueuePolicy::Drain, None)
		.await
		.expect("remove");

	assert_eq!(families_left(dir.path()), vec!["erin-bound", "erin-legacy"]);
	assert_eq!(
		ids_left(dir.path()),
		vec!["erin-bound"],
		"the identifiers of the deleted families go with them"
	);
}

#[tokio::test]
async fn a_family_of_a_former_owner_of_the_name_goes_with_the_current_account() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, spool) = store_and_spool(dir.path());
	seed(dir.path(), &store, &spool, "dora");
	// A family that carries an identifier the name held before: nothing
	// removed it, and the name is the same.
	write_tokens(
		dir.path(),
		&[("a", record("former", "dora"), Some(AccountId::new()))],
	);

	remove_account(&store, &spool, dir.path(), "dora", QueuePolicy::Drain, None)
		.await
		.expect("remove");

	assert!(families_left(dir.path()).is_empty());
}

#[tokio::test]
async fn removing_an_account_without_refresh_families_leaves_the_store_as_it_was() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, spool) = store_and_spool(dir.path());
	seed(dir.path(), &store, &spool, "dora");
	remove_account(&store, &spool, dir.path(), "dora", QueuePolicy::Drain, None)
		.await
		.expect("remove");
	assert!(
		!dir.path().join("oauth_refresh.json").exists(),
		"a removal creates no store"
	);
	assert!(!dir.path().join("oauth_refresh_ids.json").exists());

	add_account(&store, "erin", "erin@example.org");
	write_tokens(dir.path(), &[("a", record("erin-only", "erin"), None)]);
	let before = std::fs::read(dir.path().join("oauth_refresh.json")).expect("read");
	add_account(&store, "frank", "frank@example.org");
	remove_account(
		&store,
		&spool,
		dir.path(),
		"frank",
		QueuePolicy::Drain,
		None,
	)
	.await
	.expect("remove");
	assert_eq!(
		std::fs::read(dir.path().join("oauth_refresh.json")).expect("read"),
		before,
		"a store with none of the account's families is not rewritten"
	);
}

fn rule(scope: Scope) -> Rule {
	Rule {
		scope,
		class: None,
		account_id: None,
		mode: Mode::Full,
		days: 30,
	}
}

#[tokio::test]
async fn the_retention_rules_of_a_removed_account_go_and_the_others_stay() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, spool) = store_and_spool(dir.path());
	seed(dir.path(), &store, &spool, "dora");
	let root = crate::evidence::service::root_of(dir.path());
	let policy = Policy {
		rules: vec![
			rule(Scope::Account("dora".into())),
			rule(Scope::Account("erin".into())),
			rule(Scope::Tenant("acme".into())),
			rule(Scope::Server),
		],
	};
	policy::save(&root, &policy).expect("save");

	remove_account(&store, &spool, dir.path(), "dora", QueuePolicy::Drain, None)
		.await
		.expect("remove");

	let left = policy::load(&root).expect("load").rules;
	assert_eq!(
		left.into_iter().map(|rule| rule.scope).collect::<Vec<_>>(),
		vec![
			Scope::Account("erin".into()),
			Scope::Tenant("acme".into()),
			Scope::Server,
		]
	);
}

#[tokio::test]
async fn removing_an_account_without_a_policy_creates_none() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, spool) = store_and_spool(dir.path());
	seed(dir.path(), &store, &spool, "dora");
	remove_account(&store, &spool, dir.path(), "dora", QueuePolicy::Drain, None)
		.await
		.expect("remove");
	assert!(
		!crate::evidence::service::root_of(dir.path())
			.join("policy.json")
			.exists()
	);
}

#[tokio::test]
async fn the_correspondents_of_a_removed_account_go_and_the_others_stay() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, spool) = store_and_spool(dir.path());
	seed(dir.path(), &store, &spool, "dora");
	add_account(&store, "erin", "erin@example.org");
	let correspondents = crate::storage::CorrespondentStore::open(dir.path()).expect("open");
	correspondents
		.record("dora", &["ann@elsewhere.example"])
		.expect("record");
	correspondents
		.record("erin", &["ann@elsewhere.example"])
		.expect("record");

	remove_account(&store, &spool, dir.path(), "dora", QueuePolicy::Drain, None)
		.await
		.expect("remove");

	assert!(!correspondents.knows("dora", "ann@elsewhere.example"));
	assert!(correspondents.knows("erin", "ann@elsewhere.example"));
}

#[tokio::test]
async fn the_identifier_of_a_removed_account_is_retired_in_the_registry() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (store, spool) = store_and_spool(dir.path());
	seed(dir.path(), &store, &spool, "dora");
	let id = store.account_id("dora").expect("identifier");

	remove_account(&store, &spool, dir.path(), "dora", QueuePolicy::Drain, None)
		.await
		.expect("remove");
	add_account(&store, "dora", "dora@example.org");

	let registry: toml::Value = toml::from_str(
		&std::fs::read_to_string(dir.path().join("account-ids.toml")).expect("registry"),
	)
	.expect("toml");
	let tombstones = registry["tombstone"].as_array().expect("tombstones");
	assert!(
		tombstones
			.iter()
			.any(|stone| stone["id"].as_str() == Some(&id.to_string())),
		"the identifier is retired"
	);
	assert_ne!(store.account_id("dora"), Some(id), "the name starts again");
}
