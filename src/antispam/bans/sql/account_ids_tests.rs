use super::*;
use crate::db::account_ids_test_support::{check, fixture, replace_id};

#[tokio::test]
async fn failures_bans_and_known_networks_dual_write_identifiers() {
	let Some((pool, dir, name, id)) = fixture().await else {
		return;
	};
	let policy = BanPolicy {
		threshold: 1,
		account_threshold_factor: 1,
		..BanPolicy::default()
	};
	let store = PgBanStore::with_policy(pool.clone(), None, policy).with_account_ids(dir.path());
	let subject = format!("account:{name}");
	store.record_failure_inner(&subject, "imap", 100).await;
	check(&pool, "auth_failure", "subject", &subject, id).await;
	check(&pool, "auth_ban", "subject", &subject, id).await;
	store
		.record_known_network_inner(&name, "192.0.2.1".parse().unwrap(), 100)
		.await;
	check(&pool, "auth_known_network", "account", &name, id).await;
}

#[tokio::test]
async fn a_recreated_account_gets_its_new_identifier_at_once() {
	let Some((pool, dir, name, id)) = fixture().await else {
		return;
	};
	let policy = BanPolicy {
		threshold: 100,
		account_threshold_factor: 1,
		..BanPolicy::default()
	};
	let store = PgBanStore::with_policy(pool.clone(), None, policy).with_account_ids(dir.path());
	let subject = format!("account:{name}");
	store.record_failure_inner(&subject, "imap", 100).await;
	check(&pool, "auth_failure", "subject", &subject, id).await;
	let replacement = replace_id(dir.path(), &name);
	store.record_failure_inner(&subject, "imap", 100).await;
	check(&pool, "auth_failure", "subject", &subject, replacement).await;
}
