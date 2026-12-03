//! Database fixtures for the unit tests of additive writes.
use sqlx::PgPool;

pub(crate) async fn fixture() -> Option<(PgPool, tempfile::TempDir, String, uuid::Uuid)> {
	let Some(url) = std::env::var("DATABASE_URL").ok().filter(|s| !s.is_empty()) else {
		eprintln!("skipping: DATABASE_URL not set");
		return None;
	};
	let pool = crate::db::connect(&url, crate::config::DatabaseTls::Insecure, 2, None)
		.await
		.unwrap();
	let dir = tempfile::tempdir().unwrap();
	let name = format!("sql-id-{}", uuid::Uuid::now_v7().simple());
	let id = uuid::Uuid::now_v7();
	std::fs::write(
		dir.path().join("account-ids.toml"),
		format!(
			"[[account]]\nname = '{name}'\nid = '{id}'\nsource = 'dynamic'\ncreated_at = 'now'\n"
		),
	)
	.unwrap();
	Some((pool, dir, name, id))
}

pub(crate) async fn check(pool: &PgPool, table: &str, column: &str, key: &str, id: uuid::Uuid) {
	let sql = format!("SELECT count(*) FROM {table} WHERE {column} = $1 AND account_id = $2");
	let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
		.bind(key)
		.bind(id)
		.fetch_one(pool)
		.await
		.unwrap();
	assert!(count > 0, "{table} must hold the identifier");
	sqlx::query(sqlx::AssertSqlSafe(format!(
		"DELETE FROM {table} WHERE {column} = $1"
	)))
	.bind(key)
	.execute(pool)
	.await
	.unwrap();
}

/// Replace the registry entry of `name` with a new identifier, as a removal
/// followed by a recreation of the account does.
pub(crate) fn replace_id(dir: &std::path::Path, name: &str) -> uuid::Uuid {
	let id = uuid::Uuid::now_v7();
	std::fs::write(
		dir.join("account-ids.toml"),
		format!(
			"[[account]]\nname = '{name}'\nid = '{id}'\nsource = 'dynamic'\ncreated_at = 'now'\n"
		),
	)
	.unwrap();
	id
}
