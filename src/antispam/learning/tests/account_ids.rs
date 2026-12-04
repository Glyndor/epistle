use crate::antispam::corpus::BayesStore;
use crate::db::account_ids_test_support::{check, fixture, replace_id};

#[tokio::test]
async fn learning_and_switch_dual_write_account_identifiers() {
	let Some((pool, dir, name, id)) = fixture().await else {
		return;
	};
	let store = BayesStore::open(pool.clone(), dir.path()).unwrap();
	store.set_learning(&name, false).await.unwrap();
	check(&pool, "bayes_learning", "scope", &name, id).await;
	store
		.learn(&name, b"Subject: Lesson\r\n\r\nlearning words", true)
		.await
		.unwrap();
	for table in [
		"bayes_learning",
		"bayes_learned",
		"bayes_corpus",
		"bayes_token",
	] {
		check(&pool, table, "scope", &name, id).await;
	}
}

#[tokio::test]
async fn a_recreated_account_gets_its_new_identifier_at_once() {
	let Some((pool, dir, name, id)) = fixture().await else {
		return;
	};
	let store = BayesStore::open(pool.clone(), dir.path()).unwrap();
	store.set_learning(&name, false).await.unwrap();
	check(&pool, "bayes_learning", "scope", &name, id).await;
	let replacement = replace_id(dir.path(), &name);
	store.set_learning(&name, false).await.unwrap();
	check(&pool, "bayes_learning", "scope", &name, replacement).await;
}
