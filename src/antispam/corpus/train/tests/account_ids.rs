use crate::db::account_ids_test_support::{check, fixture};

#[tokio::test]
async fn training_dual_writes_account_identifiers() {
	let Some((pool, dir, name, id)) = fixture().await else {
		return;
	};
	let store = super::BayesStore::open(pool.clone(), dir.path()).unwrap();
	store.train(&name, "training words", true).await.unwrap();
	check(&pool, "bayes_token", "scope", &name, id).await;
	check(&pool, "bayes_corpus", "scope", &name, id).await;
}
