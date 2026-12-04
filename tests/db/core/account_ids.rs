//! Expand migration and resumable backfill over the real PostgreSQL schema.
use epistle::db::account_ids::{AccountIds, backfill, backfill_batch};

#[tokio::test]
async fn backfill_is_bounded_resumable_and_idempotent() {
	let Some(url) = std::env::var("DATABASE_URL").ok().filter(|s| !s.is_empty()) else {
		eprintln!("skipping: DATABASE_URL not set");
		return;
	};
	let pool = epistle::db::connect(&url, epistle::config::DatabaseTls::Insecure, 2, None)
		.await
		.unwrap();
	let dir = tempfile::tempdir().unwrap();
	let name = format!("backfill-{}", uuid::Uuid::now_v7().simple());
	let id = uuid::Uuid::now_v7();
	std::fs::write(
		dir.path().join("account-ids.toml"),
		format!(
			"[[account]]\nname = '{name}'\nid = '{id}'\nsource = 'dynamic'\ncreated_at = 'now'\n"
		),
	)
	.unwrap();
	let subject = format!("account:{name}");
	sqlx::query("INSERT INTO bayes_token (id, scope, token) SELECT gen_random_uuid(), $1, n::text FROM generate_series(1, 2001) n")
        .bind(&name).execute(&pool).await.unwrap();
	for table in ["bayes_corpus", "bayes_learning"] {
		sqlx::query(sqlx::AssertSqlSafe(format!(
			"INSERT INTO {table} (scope) VALUES ($1)"
		)))
		.bind(&name)
		.execute(&pool)
		.await
		.unwrap();
	}
	sqlx::query(
		"INSERT INTO bayes_learned (scope, digest, spam, tokens) VALUES ($1, 'old', true, 1)",
	)
	.bind(&name)
	.execute(&pool)
	.await
	.unwrap();
	sqlx::query(
		"INSERT INTO auth_known_network (account, network, last_seen) VALUES ($1, '192.0.2.1', 100)",
	)
	.bind(&name)
	.execute(&pool)
	.await
	.unwrap();
	sqlx::query(
		"INSERT INTO auth_failure (id, subject, protocol) VALUES (gen_random_uuid(), $1, 'imap')",
	)
	.bind(&subject)
	.execute(&pool)
	.await
	.unwrap();
	sqlx::query("INSERT INTO auth_ban (subject, until, reason) VALUES ($1, now(), 'test')")
		.bind(&subject)
		.execute(&pool)
		.await
		.unwrap();
	let preserved_id = uuid::Uuid::now_v7();
	sqlx::query("INSERT INTO bayes_token (id, scope, token, account_id) VALUES (gen_random_uuid(), $1, 'preserved', $2)")
        .bind(&name).bind(preserved_id).execute(&pool).await.unwrap();
	let unknown = format!("unknown-{name}");
	sqlx::query("INSERT INTO bayes_corpus (scope) VALUES ($1)")
		.bind(&unknown)
		.execute(&pool)
		.await
		.unwrap();
	let ids = AccountIds::new(dir.path());
	let mut changed = 0;
	// Stop after one full token batch, leaving 1001 token rows for the restart.
	loop {
		let batch = backfill_batch(&pool, &ids).await.unwrap();
		assert!((1..=1000).contains(&batch));
		changed += batch;
		if batch == 1000 {
			break;
		}
	}
	assert_eq!(changed, 1003);
	let remaining: i64 = sqlx::query_scalar(
		"SELECT count(*) FROM bayes_token WHERE scope = $1 AND account_id IS NULL",
	)
	.bind(&name)
	.fetch_one(&pool)
	.await
	.unwrap();
	assert_eq!(remaining, 1001);
	backfill(&pool, dir.path()).await.unwrap();
	assert_eq!(backfill_batch(&pool, &ids).await.unwrap(), 0);
	backfill(&pool, dir.path()).await.unwrap();
	let held: Option<uuid::Uuid> = sqlx::query_scalar(
		"SELECT account_id FROM bayes_token WHERE scope = $1 AND token = 'preserved'",
	)
	.bind(&name)
	.fetch_one(&pool)
	.await
	.unwrap();
	assert_eq!(held, Some(preserved_id));
	let missing: Option<uuid::Uuid> =
		sqlx::query_scalar("SELECT account_id FROM bayes_corpus WHERE scope = $1")
			.bind(&unknown)
			.fetch_one(&pool)
			.await
			.unwrap();
	assert_eq!(missing, None);
	sqlx::query("DELETE FROM bayes_corpus WHERE scope = $1")
		.bind(&unknown)
		.execute(&pool)
		.await
		.unwrap();
	for (table, column, key, expected) in [
		("bayes_token", "scope", &name, 2001i64),
		("bayes_corpus", "scope", &name, 1),
		("bayes_learned", "scope", &name, 1),
		("bayes_learning", "scope", &name, 1),
		("auth_known_network", "account", &name, 1),
		("auth_failure", "subject", &subject, 1),
		("auth_ban", "subject", &subject, 1),
	] {
		let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
			"SELECT count(*) FROM {table} WHERE {column} = $1 AND account_id = $2"
		)))
		.bind(key)
		.bind(id)
		.fetch_one(&pool)
		.await
		.unwrap();
		assert_eq!(count, expected, "{table}");
		sqlx::query(sqlx::AssertSqlSafe(format!(
			"DELETE FROM {table} WHERE {column} = $1"
		)))
		.bind(key)
		.execute(&pool)
		.await
		.unwrap();
	}
}

/// Ten accounts with one row each: a single batch fills the ten, instead of
/// one query per account.
#[tokio::test]
async fn backfill_batches_multiple_accounts() {
	let Some(url) = std::env::var("DATABASE_URL").ok().filter(|s| !s.is_empty()) else {
		eprintln!("skipping: DATABASE_URL not set");
		return;
	};
	let pool = epistle::db::connect(&url, epistle::config::DatabaseTls::Insecure, 2, None)
		.await
		.unwrap();
	let dir = tempfile::tempdir().unwrap();
	let suffix = uuid::Uuid::now_v7().simple().to_string();
	let mut registry = String::new();
	let mut accounts = Vec::new();
	for index in 0..10 {
		let name = format!("batch-{index}-{suffix}");
		let id = uuid::Uuid::now_v7();
		registry.push_str(&format!(
			"[[account]]\nname = '{name}'\nid = '{id}'\nsource = 'dynamic'\ncreated_at = 'now'\n"
		));
		accounts.push((name, id));
	}
	std::fs::write(dir.path().join("account-ids.toml"), registry).unwrap();
	for (name, _) in &accounts {
		sqlx::query("INSERT INTO bayes_learning (scope) VALUES ($1)")
			.bind(name)
			.execute(&pool)
			.await
			.unwrap();
	}
	let ids = AccountIds::new(dir.path());
	assert_eq!(backfill_batch(&pool, &ids).await.unwrap(), 10);
	for (name, id) in &accounts {
		let filled: Option<uuid::Uuid> =
			sqlx::query_scalar("SELECT account_id FROM bayes_learning WHERE scope = $1")
				.bind(name)
				.fetch_one(&pool)
				.await
				.unwrap();
		assert_eq!(filled, Some(*id), "{name}");
	}
	assert_eq!(backfill_batch(&pool, &ids).await.unwrap(), 0);
	for (name, _) in &accounts {
		sqlx::query("DELETE FROM bayes_learning WHERE scope = $1")
			.bind(name)
			.execute(&pool)
			.await
			.unwrap();
	}
}
