//! Additive account identifiers. Reads keep using the existing name keys.
use sqlx::PgPool;
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// A registry location, scoped to one store rather than global process state.
#[derive(Clone, Default)]
pub struct AccountIds {
	dir: Option<PathBuf>,
}

impl AccountIds {
	/// Resolve against this data directory on every write, including after reloads.
	pub fn new(data_dir: &Path) -> Self {
		Self {
			dir: Some(data_dir.to_path_buf()),
		}
	}

	async fn entries(&self) -> Result<Vec<(String, Uuid)>, sqlx::Error> {
		let Some(path) = self.dir.clone() else {
			return Ok(Vec::new());
		};
		tokio::task::spawn_blocking(move || crate::directory_store::sql_account_ids(&path))
			.await
			.map_err(|_| sqlx::Error::Io(std::io::Error::other("account registry task failed")))?
			.map_err(sqlx::Error::Io)
	}

	/// The entries for a write of the security tables, read fresh each time so
	/// a replaced account never keeps the identifier of the previous one. A
	/// registry that cannot be read gives no identifier and a warning: the
	/// failure or the ban of a sign-in is recorded either way, and the backfill
	/// fills the identifier in later.
	async fn current(&self) -> Vec<(String, Uuid)> {
		match self.entries().await {
			Ok(entries) => entries,
			Err(error) => {
				tracing::warn!(%error, "the account identifier registry cannot be read; rows are written without an identifier");
				Vec::new()
			}
		}
	}

	/// Exact corpus scope; the shared scope never has an account identifier.
	pub async fn scope(&self, scope: &str) -> Result<Option<Uuid>, sqlx::Error> {
		if scope.is_empty() {
			return Ok(None);
		}
		Ok(self
			.current()
			.await
			.into_iter()
			.find(|(name, _)| name == scope)
			.map(|(_, id)| id))
	}

	/// Authentication keys are lowercased. Ambiguous names have no known id.
	pub async fn account(&self, account: &str) -> Result<Option<Uuid>, sqlx::Error> {
		let entries = self.current().await;
		let mut matches = entries
			.into_iter()
			.filter(|(name, _)| name.eq_ignore_ascii_case(account));
		let first = matches.next().map(|(_, id)| id);
		Ok(if matches.next().is_some() {
			None
		} else {
			first
		})
	}

	/// Only plain account bans carry an id; IP, network and pair subjects do not.
	pub async fn subject(&self, subject: &str) -> Result<Option<Uuid>, sqlx::Error> {
		match subject.strip_prefix("account:") {
			Some(account) => self.account(account).await,
			None => Ok(None),
		}
	}
}

const TABLES: &[(&str, &str, bool)] = &[
	("bayes_learning", "scope", false),
	("bayes_learned", "scope", false),
	("bayes_corpus", "scope", false),
	("bayes_token", "scope", false),
	("auth_known_network", "account", true),
	("auth_failure", "subject", true),
	("auth_ban", "subject", true),
];

/// The keys one table is filled with, and the identifier of the account behind
/// each key. A name that only one entry of the registry answers for keeps its
/// identifier; a name that several answer for has none, and so has the shared
/// scope.
fn keys_of(entries: &[(String, Uuid)], column: &str, folded: bool) -> Vec<(String, Uuid)> {
	let mut keys: Vec<(String, Uuid)> = Vec::new();
	for (name, id) in entries {
		let key = if folded {
			if entries
				.iter()
				.filter(|(other, _)| other.eq_ignore_ascii_case(name))
				.count()
				!= 1
			{
				continue;
			}
			let lower = name.to_ascii_lowercase();
			if column == "subject" {
				format!("account:{lower}")
			} else {
				lower
			}
		} else {
			name.clone()
		};
		if key.is_empty() {
			continue;
		}
		// A name the registry lists twice keeps the identifier of its first
		// entry, the one a lookup finds.
		if keys.iter().any(|(other, _)| other == &key) {
			continue;
		}
		keys.push((key, *id));
	}
	keys
}

/// Commit at most 1000 rows of one table, of as many accounts as the batch
/// reaches. NULL is the durable cursor, so cancellation between calls needs no
/// journal. Existing ids and names are never overwritten.
pub async fn backfill_batch(pool: &PgPool, ids: &AccountIds) -> Result<u64, sqlx::Error> {
	let entries = ids.entries().await?;
	for &(table, column, folded) in TABLES {
		let keys = keys_of(&entries, column, folded);
		if keys.is_empty() {
			continue;
		}
		let names: Vec<String> = keys.iter().map(|(name, _)| name.clone()).collect();
		let identifiers: Vec<Uuid> = keys.iter().map(|(_, id)| *id).collect();
		// Identifiers come exclusively from TABLES, never from account input.
		let sql = format!(
			"WITH mapping AS (SELECT * FROM UNNEST($1::text[], $2::uuid[]) AS m(name, id)), \
			 batch AS (SELECT t.ctid, m.id FROM {table} t JOIN mapping m \
			 ON t.{column} = m.name WHERE t.account_id IS NULL LIMIT 1000) \
			 UPDATE {table} t SET account_id = batch.id FROM batch \
			 WHERE t.ctid = batch.ctid AND t.account_id IS NULL"
		);
		let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
			.bind(&names)
			.bind(&identifiers)
			.execute(pool)
			.await?
			.rows_affected();
		if rows > 0 {
			return Ok(rows);
		}
	}
	Ok(0)
}

/// Startup backfill, safe to interrupt and repeat. Log counters only.
pub async fn backfill(pool: &PgPool, data_dir: &Path) -> Result<(), sqlx::Error> {
	let ids = AccountIds::new(data_dir);
	let (mut batches, mut rows) = (0u64, 0u64);
	loop {
		let changed = backfill_batch(pool, &ids).await?;
		if changed == 0 {
			break;
		}
		batches += 1;
		rows += changed;
		tracing::info!(batches, rows, "SQL account identifier backfill");
	}
	tracing::info!(batches, rows, "SQL account identifier backfill complete");
	Ok(())
}

#[cfg(test)]
mod tests {
	use super::*;
	#[tokio::test]
	async fn lookups_follow_registry_replacements_and_reject_ambiguous_auth_names() {
		let dir = tempfile::tempdir().unwrap();
		let ids = AccountIds::new(dir.path());
		let first = Uuid::now_v7();
		let second = Uuid::now_v7();
		let row = |name: &str, id: Uuid| {
			format!(
				"[[account]]\nname = '{name}'\nid = '{id}'\nsource = 'dynamic'\ncreated_at = 'now'\n"
			)
		};
		let path = dir.path().join("account-ids.toml");
		std::fs::write(&path, row("Alice", first)).unwrap();
		assert_eq!(ids.scope("Alice").await.unwrap(), Some(first));
		assert_eq!(ids.scope("alice").await.unwrap(), None);
		assert_eq!(ids.subject("account:alice").await.unwrap(), Some(first));
		std::fs::write(&path, row("Alice", second)).unwrap();
		assert_eq!(ids.scope("Alice").await.unwrap(), Some(second));
		std::fs::write(&path, row("Alice", first) + &row("alice", second)).unwrap();
		assert_eq!(ids.account("alice").await.unwrap(), None);
	}

	#[tokio::test]
	async fn absent_registry_and_shared_scope_have_no_id() {
		let dir = tempfile::tempdir().unwrap();
		let ids = AccountIds::new(dir.path());
		assert_eq!(ids.scope("").await.unwrap(), None);
		assert_eq!(ids.scope("unknown").await.unwrap(), None);
		assert_eq!(ids.subject("ip:192.0.2.1").await.unwrap(), None);
	}
}
