//! How long a query that an inbound session waits for may take. A database
//! that accepts a statement and stops answering would otherwise keep the
//! session and the pooled connection for good.

use std::future::Future;
use std::time::Duration;

/// The lookup of one tally.
pub(in crate::antispam) const SHORT: Duration = Duration::from_secs(5);

/// `operation` within `limit`. Past it the operation is dropped.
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
