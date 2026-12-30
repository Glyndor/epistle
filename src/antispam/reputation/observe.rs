//! Recording one observation. A spam observation counts only when its source
//! network has not counted for the same identity within the hour. The check
//! and the tally are one transaction, and both live in the database, so a
//! restart does not reset the cap. Each verified sender is also noted, up to
//! [`SENDERS_PER_DOMAIN`] per domain, so the status can say when one domain
//! is mailed by many senders.

use std::future::Future;
use std::time::Duration;

use sqlx::{PgPool, Postgres, Transaction};
use tokio::sync::Semaphore;

use super::Scope;

/// Most distinct senders noted for one domain. A domain at the cap is
/// reported as having at least this many.
pub const SENDERS_PER_DOMAIN: i64 = 1000;

/// What a message taught the tally of its identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
	/// Delivered to the inbox.
	Ham,
	/// Refused, or quarantined, for its content. `network` is the source
	/// network the hourly cap counts it under.
	Spam {
		/// The `/24` or `/64` of the connection (see `source_network`).
		network: String,
	},
}

/// Add one observation to the tally of `(scope, value)` in `tx`. The stored
/// counts are faded by the time since the last write before the observation
/// is added, so the fading is computed here, when the row is written.
pub(super) async fn add_tally(
	tx: &mut Transaction<'_, Postgres>,
	half_life_days: u32,
	scope: Scope,
	value: &str,
	ham: i64,
	spam: i64,
) -> Result<(), sqlx::Error> {
	sqlx::query!(
		"INSERT INTO reputation (id, scope, value, ham_count, spam_count) VALUES ($1, $2, $3, $4, $5) ON CONFLICT (scope, value) DO UPDATE SET ham_count = ROUND(reputation.ham_count * POWER(0.5::float8, GREATEST(0, EXTRACT(EPOCH FROM (now() - reputation.last_seen)))::float8 / ($6::float8 * 86400.0)))::bigint + $4, spam_count = ROUND(reputation.spam_count * POWER(0.5::float8, GREATEST(0, EXTRACT(EPOCH FROM (now() - reputation.last_seen)))::float8 / ($6::float8 * 86400.0)))::bigint + $5, last_seen = now(), updated_at = now()",
		uuid::Uuid::now_v7(),
		scope.as_str(),
		value,
		ham,
		spam,
		f64::from(half_life_days.max(1)),
	)
	.execute(&mut **tx)
	.await?;
	Ok(())
}

/// Record `outcome` for the identity `(scope, value)`. Returns whether it was
/// counted: a spam observation within the hourly cap of its network is not.
/// `value` must already be lower case.
pub async fn observe(
	pool: &PgPool,
	half_life_days: u32,
	scope: Scope,
	value: &str,
	outcome: &Outcome,
) -> Result<bool, sqlx::Error> {
	let mut tx = pool.begin().await?;
	let (ham, spam) = match outcome {
		Outcome::Ham => (1_i64, 0_i64),
		Outcome::Spam { network } => {
			// Claims the hour of this network for this identity: the row is
			// written when the network has not counted in the last hour.
			let claimed = sqlx::query!(
				"INSERT INTO reputation_spam_seen (network, scope, value, seen_at) VALUES ($1, $2, $3, now()) ON CONFLICT (network, scope, value) DO UPDATE SET seen_at = now() WHERE reputation_spam_seen.seen_at <= now() - INTERVAL '1 hour'",
				network,
				scope.as_str(),
				value,
			)
			.execute(&mut *tx)
			.await?
			.rows_affected();
			if claimed == 0 {
				tx.commit().await?;
				return Ok(false);
			}
			(0_i64, 1_i64)
		}
	};
	add_tally(&mut tx, half_life_days, scope, value, ham, spam).await?;
	tx.commit().await?;
	Ok(true)
}

/// Note that `sender` (a full address, lower case) mailed `domain`. A sender
/// already noted is refreshed, at the cap too; a new one is noted only while
/// the domain has fewer than [`SENDERS_PER_DOMAIN`] noted. The count and the
/// insert run under a lock on the domain, so concurrent writers cannot both
/// pass the count.
pub async fn note_sender(pool: &PgPool, domain: &str, sender: &str) -> Result<(), sqlx::Error> {
	let mut tx = pool.begin().await?;
	sqlx::query("SET LOCAL lock_timeout = '2s'")
		.execute(&mut *tx)
		.await?;
	sqlx::query("SET LOCAL statement_timeout = '5s'")
		.execute(&mut *tx)
		.await?;
	sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
		.bind(format!("reputation-sender:{domain}"))
		.execute(&mut *tx)
		.await?;
	let refreshed = sqlx::query(
		"UPDATE reputation_sender SET seen_at = now() WHERE domain = $1 AND sender = $2",
	)
	.bind(domain)
	.bind(sender)
	.execute(&mut *tx)
	.await?
	.rows_affected();
	if refreshed == 0 {
		// A separate statement, so that it sees the writers committed before
		// the lock was taken.
		let (count,): (i64,) = sqlx::query_as(
			"SELECT count(*) FROM (SELECT 1 FROM reputation_sender WHERE domain = $1 LIMIT $2) AS capped",
		)
		.bind(domain)
		.bind(SENDERS_PER_DOMAIN)
		.fetch_one(&mut *tx)
		.await?;
		if count < SENDERS_PER_DOMAIN {
			sqlx::query(
				"INSERT INTO reputation_sender (domain, sender, seen_at) VALUES ($1, $2, now())",
			)
			.bind(domain)
			.bind(sender)
			.execute(&mut *tx)
			.await?;
		}
	}
	tx.commit().await
}

/// The domain a verified identity names: itself for a domain, the part after
/// the `@` for a sender address.
pub fn domain_of(scope: Scope, value: &str) -> &str {
	match scope {
		Scope::Sender => value.rsplit_once('@').map_or(value, |(_, domain)| domain),
		_ => value,
	}
}

/// [`observe`] and [`note_sender`] on a task of its own, logging a failure.
/// Used where a message is being answered: recording never delays the reply,
/// and a database error is only logged.
pub fn observe_in_background(
	pool: PgPool,
	half_life_days: u32,
	scope: Scope,
	value: String,
	outcome: Outcome,
	sender: String,
) {
	spawn_bounded(&OUTSTANDING, RECORD_DEADLINE, async move {
		if let Err(error) = note_sender(&pool, domain_of(scope, &value), &sender).await {
			tracing::warn!(%error, "failed to note a sender");
		}
		if let Err(error) = observe(&pool, half_life_days, scope, &value, &outcome).await {
			tracing::warn!(%error, "failed to record reputation");
		}
	});
}

/// Most background observations running at once. When all slots are taken
/// the observation is dropped and logged; nothing waits for a slot.
const MAX_OUTSTANDING: usize = 128;

/// Longest one background observation may run before it is abandoned.
const RECORD_DEADLINE: Duration = Duration::from_secs(5);

static OUTSTANDING: Semaphore = Semaphore::const_new(MAX_OUTSTANDING);

/// Run `work` in the background if a slot in `slots` is free, and report
/// whether it was started. The slot is held until `work` finishes or
/// `deadline` expires, whichever is first.
fn spawn_bounded<F>(slots: &'static Semaphore, deadline: Duration, work: F) -> bool
where
	F: Future<Output = ()> + Send + 'static,
{
	let Ok(permit) = slots.try_acquire() else {
		tracing::warn!("reputation background queue full; observation dropped");
		return false;
	};
	tokio::spawn(async move {
		let _permit = permit;
		if tokio::time::timeout(deadline, work).await.is_err() {
			tracing::warn!("reputation observation timed out");
		}
	});
	true
}

#[cfg(test)]
mod admission_tests {
	use std::future::pending;
	use std::time::Duration;

	use tokio::sync::Semaphore;

	use super::spawn_bounded;

	const DEADLINE: Duration = Duration::from_secs(5);

	#[tokio::test(start_paused = true)]
	async fn background_admission_is_bounded() {
		static SLOTS: Semaphore = Semaphore::const_new(2);
		assert!(spawn_bounded(&SLOTS, DEADLINE, pending()));
		assert!(spawn_bounded(&SLOTS, DEADLINE, pending()));
		assert!(!spawn_bounded(&SLOTS, DEADLINE, pending()));
	}

	#[tokio::test(start_paused = true)]
	async fn a_stuck_observation_frees_its_slot_at_the_deadline() {
		static SLOTS: Semaphore = Semaphore::const_new(1);
		assert!(spawn_bounded(&SLOTS, DEADLINE, pending()));
		assert!(!spawn_bounded(&SLOTS, DEADLINE, pending()));
		tokio::time::sleep(DEADLINE + Duration::from_millis(1)).await;
		assert!(spawn_bounded(&SLOTS, DEADLINE, pending()));
	}

	#[tokio::test(start_paused = true)]
	async fn a_finished_observation_frees_its_slot() {
		static SLOTS: Semaphore = Semaphore::const_new(1);
		assert!(spawn_bounded(&SLOTS, DEADLINE, async {}));
		tokio::time::sleep(Duration::from_millis(1)).await;
		assert!(spawn_bounded(&SLOTS, DEADLINE, pending()));
	}
}
