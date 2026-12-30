//! A user's move of a message into or out of Junk, taken as one observation
//! of the verified sender it arrived from. The learning ledger decides
//! whether the lesson is new, so one message moves the tally once; the number
//! of moves an account may make in a day is bounded.

use std::time::Duration;

use sqlx::PgPool;

use super::{Scope, add_tally, identity::verified_on_arrival};
use crate::antispam::corpus::BayesStore;
use crate::antispam::deadline::{WHOLE_SCOPE, bounded, limit_statements};

/// The longest a move may take, the wait for a connection and for the row
/// locks included. A move is taken under the learning lock of its account, so
/// a move that cannot finish gives the lock back instead of holding it.
const MOVE_WAIT: Duration = Duration::from_secs(5);

/// Moves per account per day that may move a tally. A move past it teaches
/// the account's corpus as before and leaves the reputation alone.
pub const MOVES_PER_ACCOUNT_DAY: i32 = 100;

impl BayesStore {
	/// Carry the moves the account has spent from `old` to `new`, so that a
	/// rename neither renews its own budget nor leaves it spent for the next
	/// holder of `old`. A row `new` already has for the same day gives way to
	/// the one of the account, and running this again changes nothing. The same
	/// name twice is no rename and removes nothing.
	pub async fn rename_move_days(&self, old: &str, new: &str) -> Result<(), sqlx::Error> {
		if old == new {
			return Ok(());
		}
		bounded(WHOLE_SCOPE, async {
			let mut tx = self.pool.begin().await?;
			limit_statements(&mut tx, WHOLE_SCOPE).await?;
			sqlx::query(
				"DELETE FROM reputation_move_day t WHERE t.account = $2 AND EXISTS \
				 (SELECT 1 FROM reputation_move_day o WHERE o.account = $1 AND o.day = t.day)",
			)
			.bind(old)
			.bind(new)
			.execute(&mut *tx)
			.await?;
			sqlx::query("UPDATE reputation_move_day SET account = $2 WHERE account = $1")
				.bind(old)
				.bind(new)
				.execute(&mut *tx)
				.await?;
			tx.commit().await
		})
		.await
	}

	/// Drop the moves spent by `account`, with its removal, so that the next
	/// holder of the name starts with a whole day's budget.
	pub async fn forget_move_days(&self, account: &str) -> Result<(), sqlx::Error> {
		bounded(WHOLE_SCOPE, async {
			let mut tx = self.pool.begin().await?;
			limit_statements(&mut tx, WHOLE_SCOPE).await?;
			sqlx::query("DELETE FROM reputation_move_day WHERE account = $1")
				.bind(account)
				.execute(&mut *tx)
				.await?;
			tx.commit().await
		})
		.await
	}
}

/// What the server needs to read a stored message's verified sender.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MoveReputation {
	/// The half-life tallies fade by (`[antispam] reputation_half_life_days`).
	pub half_life_days: u32,
	/// The server's host name, which its own results carry as authserv-id.
	pub hostname: String,
	/// The shared domains. Their tallies are per full address, which a stored
	/// message does not hold in its results, so a move does not adjust them.
	pub shared: Vec<String>,
}

/// Adjust the tally of the verified sender of the stored message `raw` by one
/// (spam for a move into Junk, ham for a move out), when `account` has moves
/// left for today. Returns whether the tally moved. A message with no
/// verified sender moves nothing.
pub async fn adjust_for_move(
	pool: &PgPool,
	settings: &MoveReputation,
	account: &str,
	raw: &[u8],
	spam: bool,
) -> Result<bool, sqlx::Error> {
	let Some(domain) = verified_on_arrival(raw, &settings.hostname) else {
		return Ok(false);
	};
	if super::is_shared(&settings.shared, &domain) {
		return Ok(false);
	}
	tokio::time::timeout(
		MOVE_WAIT,
		adjust_locked(pool, settings, account, &domain, spam),
	)
	.await
	.map_err(|_| sqlx::Error::PoolTimedOut)?
}

/// The budget and the tally of one move, in one transaction whose locks wait
/// a bounded time. Dropped unfinished, the transaction rolls back.
async fn adjust_locked(
	pool: &PgPool,
	settings: &MoveReputation,
	account: &str,
	domain: &str,
	spam: bool,
) -> Result<bool, sqlx::Error> {
	let mut tx = pool.begin().await?;
	sqlx::query("SET LOCAL lock_timeout = '2s'")
		.execute(&mut *tx)
		.await?;
	sqlx::query("SET LOCAL statement_timeout = '5s'")
		.execute(&mut *tx)
		.await?;
	// The day's budget of the account is taken first: a move past it changes
	// nothing else.
	let taken = sqlx::query!(
		"INSERT INTO reputation_move_day (account, day, moves) VALUES ($1, CURRENT_DATE, 1) ON CONFLICT (account, day) DO UPDATE SET moves = reputation_move_day.moves + 1 WHERE reputation_move_day.moves < $2",
		account,
		MOVES_PER_ACCOUNT_DAY,
	)
	.execute(&mut *tx)
	.await?
	.rows_affected();
	if taken == 0 {
		tx.rollback().await?;
		return Ok(false);
	}
	// Days gone by are no longer needed: removed as the budget is taken.
	sqlx::query!("DELETE FROM reputation_move_day WHERE day < CURRENT_DATE")
		.execute(&mut *tx)
		.await?;
	let (ham, spam_count) = if spam { (0, 1) } else { (1, 0) };
	add_tally(
		&mut tx,
		settings.half_life_days,
		Scope::Domain,
		domain,
		ham,
		spam_count,
	)
	.await?;
	tx.commit().await?;
	Ok(true)
}

#[cfg(test)]
mod tests {
	use super::*;

	/// The pool names no server, so a move that reached the database would
	/// fail instead of answering that nothing moved.
	#[tokio::test]
	async fn a_move_of_mail_from_a_shared_domain_moves_nothing() {
		let pool = PgPool::connect_lazy("postgres://move:move@127.0.0.1:1/none").expect("pool");
		let settings = MoveReputation {
			half_life_days: 30,
			hostname: "mail.example.org".to_owned(),
			shared: vec!["shared.example".to_owned()],
		};
		let raw = b"Authentication-Results: mail.example.org;\r\n\tspf=pass smtp.mailfrom=shared.example\r\n\r\nbody\r\n";
		assert_eq!(
			verified_on_arrival(raw, &settings.hostname).as_deref(),
			Some("shared.example")
		);
		for spam in [true, false] {
			let moved = adjust_for_move(&pool, &settings, "bob", raw, spam).await;
			assert!(!moved.expect("no database is asked"));
		}
	}
}
