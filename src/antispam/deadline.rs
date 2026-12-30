//! How long an operation that holds what others wait for may take. A database
//! that accepts a statement and stops answering would otherwise keep the lock
//! and the pooled connection for good.

use std::future::Future;
use std::time::Duration;

/// The sign-in bookkeeping of one subject, or one lesson of a corpus.
pub(in crate::antispam) const SHORT: Duration = Duration::from_secs(5);

/// Dropping or moving a whole scope, which takes as long as what it holds.
pub(in crate::antispam) const WHOLE_SCOPE: Duration =
	Duration::from_secs(if cfg!(test) { 3 } else { 30 });

/// `operation`, from its first lock to its commit, within `limit`. Past it the
/// operation is dropped, which releases its guards and rolls its transaction
/// back.
pub(in crate::antispam) async fn bounded<T>(
	limit: Duration,
	operation: impl Future<Output = Result<T, sqlx::Error>>,
) -> Result<T, sqlx::Error> {
	tokio::time::timeout(limit, operation)
		.await
		.unwrap_or_else(|_| Err(timed_out()))
}

/// The error of an operation that outlived its limit.
pub(in crate::antispam) fn timed_out() -> sqlx::Error {
	sqlx::Error::Io(std::io::ErrorKind::TimedOut.into())
}

/// Have the server give up as well on a statement of `tx` that nears `limit`,
/// so that what the transaction locked there is released.
pub(in crate::antispam) async fn limit_statements(
	tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
	limit: Duration,
) -> Result<(), sqlx::Error> {
	let millis = limit.saturating_sub(Duration::from_millis(500)).as_millis();
	sqlx::query("SELECT set_config('statement_timeout', $1, true)")
		.bind(format!("{millis}ms"))
		.execute(&mut **tx)
		.await?;
	Ok(())
}
