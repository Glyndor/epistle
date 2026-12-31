//! The operator's view of the tallies, shared by `epistle antispam
//! reputation` and `/api/v1/antispam/reputation`. Every count is faded to the
//! moment it is read, as a screen would see it.

use sqlx::PgPool;

use super::Scope;
use super::decay::{decay_factor, decayed};

/// The longest a reset waits for a connection from the pool.
const CONNECT_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Most rows one listing returns.
pub const MAX_LIST: i64 = 500;

/// One tally as an operator sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
	/// `domain` or `sender`.
	pub scope: String,
	/// The domain or the full sender address.
	pub value: String,
	/// Accepted observations, faded.
	pub ham: i64,
	/// Refused or quarantined observations, faded.
	pub spam: i64,
	/// When the tally was last written, in Unix seconds.
	pub last_seen: i64,
}

/// The scope a key names: an address (it has an `@`) is a sender, anything
/// else a domain. The key is lower-cased by the caller.
pub fn key_scope(key: &str) -> Scope {
	if key.contains('@') {
		Scope::Sender
	} else {
		Scope::Domain
	}
}

/// One page of the tallies, ordered by scope and value.
pub async fn list(
	pool: &PgPool,
	half_life_days: u32,
	limit: i64,
	offset: i64,
) -> Result<Vec<Entry>, sqlx::Error> {
	let rows = sqlx::query!(
		"SELECT scope, value, ham_count, spam_count, GREATEST(0, EXTRACT(EPOCH FROM (now() - last_seen)))::float8 AS \"age_secs!\", EXTRACT(EPOCH FROM last_seen)::bigint AS \"last_seen!\" FROM reputation ORDER BY scope, value LIMIT $1 OFFSET $2",
		limit.clamp(1, MAX_LIST),
		offset.max(0),
	)
	.fetch_all(pool)
	.await?;
	Ok(rows
		.into_iter()
		.map(|row| {
			let factor = decay_factor(row.age_secs, half_life_days);
			Entry {
				scope: row.scope,
				value: row.value,
				ham: decayed(row.ham_count, factor),
				spam: decayed(row.spam_count, factor),
				last_seen: row.last_seen,
			}
		})
		.collect())
}

/// The domains noted with more distinct senders than `threshold`, with their
/// count (at most [`SENDERS_PER_DOMAIN`](super::SENDERS_PER_DOMAIN) per domain).
pub async fn senders_over(
	pool: &PgPool,
	threshold: i64,
) -> Result<Vec<(String, i64)>, sqlx::Error> {
	let rows = sqlx::query!(
		"SELECT domain, count(*) AS \"senders!\" FROM reputation_sender GROUP BY domain HAVING count(*) > $1 ORDER BY domain",
		threshold,
	)
	.fetch_all(pool)
	.await?;
	Ok(rows
		.into_iter()
		.map(|row| (row.domain, row.senders))
		.collect())
}

/// The tally of one key, or `None` when it has no history.
pub async fn show(
	pool: &PgPool,
	half_life_days: u32,
	key: &str,
) -> Result<Option<Entry>, sqlx::Error> {
	let key = key.to_ascii_lowercase();
	let row = sqlx::query!(
		"SELECT scope, value, ham_count, spam_count, GREATEST(0, EXTRACT(EPOCH FROM (now() - last_seen)))::float8 AS \"age_secs!\", EXTRACT(EPOCH FROM last_seen)::bigint AS \"last_seen!\" FROM reputation WHERE scope = $1 AND value = $2",
		key_scope(&key).as_str(),
		key,
	)
	.fetch_optional(pool)
	.await?;
	Ok(row.map(|row| {
		let factor = decay_factor(row.age_secs, half_life_days);
		Entry {
			scope: row.scope,
			value: row.value,
			ham: decayed(row.ham_count, factor),
			spam: decayed(row.spam_count, factor),
			last_seen: row.last_seen,
		}
	}))
}

/// What a reset removed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Removed {
	/// Tallies removed (0 or 1).
	pub tallies: u64,
	/// Hourly spam markers removed, which may exist without a tally.
	pub markers: u64,
}

impl Removed {
	/// Whether the reset removed anything.
	pub fn any(self) -> bool {
		self.tallies > 0 || self.markers > 0
	}
}

/// Forget the tally of one key, and the hourly cap its network held for it.
pub async fn reset(pool: &PgPool, key: &str) -> Result<Removed, sqlx::Error> {
	Ok(reset_if(pool, key, || true).await?.unwrap_or_default())
}

/// [`reset`], asking `authorize` once the database has given the reset its
/// connection and before anything is deleted. `None` when it says no: the
/// transaction is dropped and nothing is changed.
pub async fn reset_if(
	pool: &PgPool,
	key: &str,
	authorize: impl FnOnce() -> bool,
) -> Result<Option<Removed>, sqlx::Error> {
	let key = key.to_ascii_lowercase();
	let scope = key_scope(&key);
	// A connection, a row lock and a statement each have a deadline: a reset
	// that cannot get any of them fails, and the caller answers unavailable.
	let mut tx = tokio::time::timeout(CONNECT_WAIT, pool.begin())
		.await
		.map_err(|_| sqlx::Error::PoolTimedOut)??;
	if !authorize() {
		return Ok(None);
	}
	sqlx::query("SET LOCAL lock_timeout = '2s'")
		.execute(&mut *tx)
		.await?;
	sqlx::query("SET LOCAL statement_timeout = '5s'")
		.execute(&mut *tx)
		.await?;
	// Serializes the reset against the writers of the spam markers: an
	// observation either commits its marker and its tally before the reset
	// deletes them, or waits and counts nothing the reset has removed.
	sqlx::query("LOCK TABLE reputation_spam_seen IN SHARE ROW EXCLUSIVE MODE")
		.execute(&mut *tx)
		.await?;
	let markers = sqlx::query!(
		"DELETE FROM reputation_spam_seen WHERE scope = $1 AND value = $2",
		scope.as_str(),
		key,
	)
	.execute(&mut *tx)
	.await?
	.rows_affected();
	let tallies = sqlx::query!(
		"DELETE FROM reputation WHERE scope = $1 AND value = $2",
		scope.as_str(),
		key,
	)
	.execute(&mut *tx)
	.await?
	.rows_affected();
	tx.commit().await?;
	Ok(Some(Removed { tallies, markers }))
}

#[cfg(test)]
mod tests;
