//! The transaction that teaches one verdict, once.
//!
//! # Lock order
//!
//! Every path that writes the corpus of an account takes its locks in this
//! order, so two of them can wait for each other but never wait in a circle:
//!
//! 1. the row of the account in `bayes_learning`;
//! 2. the rows of `bayes_learned`;
//! 3. the row of the account in `bayes_corpus`;
//! 4. the rows of `bayes_token`.
//!
//! [`BayesStore::learn`] and the reset and removal in [`super::reset`] follow
//! it. `BayesStore::train`, which teaches the shared corpus from the SMTP
//! path, takes `bayes_corpus` and then `bayes_token`, a suffix of the same
//! order, and shares the in-process `scope_lock` with them. A transaction that
//! PostgreSQL abandons anyway is run again ([`super::retry`]).
//!
//! # Versions of the reading
//!
//! Each row of `bayes_learned` records the version of the tokeniser its lesson
//! was counted with: version 1 for a row that predates the column, `TOKENISER`
//! now. A lesson of the legacy version is taken back with the
//! legacy reading (`scoring_text::reading_v1`), and a message is looked up under
//! the digest of the current reading first and then under the digest of the
//! legacy one, so a message learned before the upgrade is recognised.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use sqlx::{Connection, Postgres, Transaction};

use super::retry::retrying;
use super::{LearnOutcome, Lesson};
use crate::antispam::corpus::{BayesStore, SHARED};
use crate::antispam::scoring_text::reading_v1;
use crate::antispam::scoring_text::scoring_text;
use rows::{
	Counter, adjust, bump, held_row, make_room, over_budget, rows_missing, spend, write_tokens,
};

mod rows;

/// The version of the tokeniser a new lesson is counted with.
pub(super) const TOKENISER: i16 = 2;

/// A message as the ledger keys it: its reading under the current tokeniser,
/// and under the legacy one, which is the same text when the two read it alike.
pub(super) struct Reading<'a> {
	text: &'a str,
	tokens: &'a [String],
	digest: &'a str,
	legacy_text: &'a str,
	legacy_digest: &'a str,
}

/// The row of a message already learned, as the ledger holds it.
#[derive(Clone, Copy)]
struct Held<'a> {
	/// The digest the row is stored under.
	digest: &'a str,
	/// The tokens counted for the row.
	counted: usize,
	/// The version of the tokeniser the row was counted with.
	version: i16,
}

/// What a lesson finds on the account it writes to.
#[derive(Clone, Copy)]
struct Account {
	account_id: Option<uuid::Uuid>,
	/// Tokens the account wrote today.
	spent: i64,
	/// Token rows the account holds.
	token_rows: i64,
}

impl BayesStore {
	/// The keyed hash that names a message in the ledger: the text read of
	/// the message under the instance key, hex encoded. It is not a token
	/// hash, so the two never share a space.
	fn message_digest(&self, text: &str) -> String {
		let mut context = ring::hmac::Context::with_key(&self.mac);
		context.update(b"learned-message\0");
		context.update(text.as_bytes());
		context
			.sign()
			.as_ref()
			.iter()
			.fold(String::new(), |mut acc, byte| {
				use std::fmt::Write;
				let _ = write!(acc, "{byte:02x}");
				acc
			})
	}

	/// Teach the corpus of `scope` that the raw message `raw` is spam
	/// (`spam`) or ham, once.
	///
	/// The message is reduced first to the text a person reads of it, as the
	/// SMTP path does (see [`scoring_text`]): headers and text parts, cut to a
	/// window, at most [`LearnLimits::tokens_per_lesson`](super::LearnLimits)
	/// distinct tokens. A message that cannot be read is
	/// [`LearnOutcome::Unread`] and costs nothing but the reading.
	///
	/// - A message the account has not learned is added.
	/// - The same verdict again changes nothing.
	/// - The other verdict takes back the earlier lesson, token by token,
	///   and adds the new one.
	///
	/// The ledger row, the token counts, the message totals and the
	/// counters change in one transaction. An error leaves all of them as
	/// they were, so nothing is trained without being recorded. The shared
	/// scope never learns from a user.
	pub async fn learn(
		&self,
		scope: &str,
		raw: &[u8],
		spam: bool,
	) -> Result<LearnOutcome, sqlx::Error> {
		Ok(self.learn_timed(scope, raw, spam).await?.outcome)
	}

	/// [`BayesStore::learn`], also saying how long it kept the worker busy
	/// ([`Lesson::busy`]).
	pub async fn learn_timed(
		&self,
		scope: &str,
		raw: &[u8],
		spam: bool,
	) -> Result<Lesson, sqlx::Error> {
		let (outcome, busy) = self.learn_accounted(scope, raw, spam).await;
		outcome.map(|outcome| Lesson { outcome, busy })
	}

	/// [`BayesStore::learn`] with the time it kept the worker busy, whatever
	/// became of the lesson: the reduction of the message, then everything
	/// from the moment the store's lock is held, every attempt and the wait
	/// between them included, a failed one as much as one that taught. The
	/// wait for the lock and for a pooled connection is not in it, because
	/// that time belongs to whoever held them.
	pub async fn learn_accounted(
		&self,
		scope: &str,
		raw: &[u8],
		spam: bool,
	) -> (Result<LearnOutcome, sqlx::Error>, Duration) {
		if scope == SHARED {
			return (Ok(LearnOutcome::Skipped), Duration::ZERO);
		}
		// Read and hashed before anything is locked, so the work that grows
		// with the message never holds the lock.
		let started = Instant::now();
		let (reduced, legacy) =
			crate::util::blocking::may_block(|| (scoring_text(raw), reading_v1::scoring_text(raw)));
		if reduced.unread {
			tracing::warn!("a message that could not be read was not learned from");
			return (Ok(LearnOutcome::Unread), started.elapsed());
		}
		let tokens = self.lesson_tokens(&reduced.text, self.limits.tokens_per_lesson);
		let digest = self.message_digest(&reduced.text);
		let differs = !legacy.unread && legacy.text != reduced.text;
		let legacy_digest = if differs {
			self.message_digest(&legacy.text)
		} else {
			digest.clone()
		};
		let reading = Reading {
			text: &reduced.text,
			tokens: &tokens,
			digest: &digest,
			legacy_text: if differs { &legacy.text } else { &reduced.text },
			legacy_digest: &legacy_digest,
		};
		let prepared = started.elapsed();
		let _scope_guard = self.scope_lock.lock().await;
		let locked = Instant::now();
		if self
			.tombstones
			.lock()
			.unwrap_or_else(|error| error.into_inner())
			.contains(scope)
		{
			return (Ok(LearnOutcome::Skipped), prepared);
		}
		let pool_wait = AtomicU64::new(0);
		let outcome = retrying(|| self.learn_once(scope, &reading, spam, &pool_wait)).await;
		let waited = Duration::from_nanos(pool_wait.load(Ordering::Relaxed));
		let busy = prepared.saturating_add(locked.elapsed().saturating_sub(waited));
		(outcome, busy)
	}

	/// One attempt of [`BayesStore::learn`].
	async fn learn_once(
		&self,
		scope: &str,
		reading: &Reading<'_>,
		spam: bool,
		pool_wait: &AtomicU64,
	) -> Result<LearnOutcome, sqlx::Error> {
		let limits = self.limits;
		let account_id = self.account_ids.scope(scope).await?;
		// The wait for a pooled connection is not the lesson's own time.
		let asked = Instant::now();
		let connection = self.pool.acquire().await;
		pool_wait.fetch_add(
			u64::try_from(asked.elapsed().as_nanos()).unwrap_or(u64::MAX),
			Ordering::Relaxed,
		);
		let mut connection = connection?;
		let mut tx = connection.begin().await?;
		// A row that starts here does not know how many token rows the account
		// holds (-1), because it may have learned before the record existed.
		// It is counted below, once the row is locked, and not here: a count
		// taken while another transaction removes the account would be of
		// rows that are about to go.
		sqlx::query(
			"INSERT INTO bayes_learning (scope, token_rows, account_id) VALUES ($1, -1, $2) \
			 ON CONFLICT (scope) DO UPDATE SET \
			 account_id = COALESCE(EXCLUDED.account_id, bayes_learning.account_id)",
		)
		.bind(scope)
		.bind(account_id)
		.execute(&mut *tx)
		.await?;
		// The row lock serializes every lesson of the account, in this
		// process and in any other.
		let Some((enabled, entries, token_rows, spent)) =
			sqlx::query_as::<_, (bool, i64, i64, i64)>(
				"SELECT enabled, entries, token_rows, \
				 CASE WHEN budget_day = CURRENT_DATE THEN budget_tokens ELSE 0 END \
				 FROM bayes_learning WHERE scope = $1 FOR UPDATE",
			)
			.bind(scope)
			.fetch_optional(&mut *tx)
			.await?
		else {
			// The account was removed between the two statements.
			tx.rollback().await?;
			return Ok(LearnOutcome::Skipped);
		};
		if !enabled {
			tx.rollback().await?;
			return Ok(LearnOutcome::Disabled);
		}
		let token_rows = if token_rows < 0 {
			sqlx::query_scalar(
				"UPDATE bayes_learning SET token_rows = \
				 (SELECT COUNT(*) FROM bayes_token WHERE scope = $1) \
				 WHERE scope = $1 RETURNING token_rows",
			)
			.bind(scope)
			.fetch_one(&mut *tx)
			.await?
		} else {
			token_rows
		};
		let account = Account {
			account_id,
			spent,
			token_rows,
		};
		// The current digest first, then the legacy one: a message learned
		// before the tokeniser changed is the same message. Only a row of
		// that tokeniser was made with the legacy digest of its message.
		let mut found = reading.digest;
		let mut held = held_row(&mut tx, scope, found).await?;
		if held.is_none() && reading.legacy_digest != reading.digest {
			found = reading.legacy_digest;
			held = held_row(&mut tx, scope, found)
				.await?
				.filter(|&(_, _, version)| version == 1);
		}
		let outcome = match held {
			Some((held_spam, _, _)) if held_spam == spam => {
				bump(&mut tx, scope, Counter::Repeated).await?;
				LearnOutcome::Repeated
			}
			Some((_, counted, version)) => {
				let held = Held {
					digest: found,
					counted: usize::try_from(counted).unwrap_or(0),
					version,
				};
				self.relearn(&mut tx, scope, account, reading, spam, held)
					.await?
			}
			None if over_budget(spent, reading.tokens.len(), &limits) => {
				bump(&mut tx, scope, Counter::Throttled).await?;
				LearnOutcome::Throttled
			}
			None => {
				let new_rows = rows_missing(&mut tx, scope, reading.tokens).await?;
				if new_rows > 0 && token_rows.saturating_add(new_rows) > limits.token_rows {
					bump(&mut tx, scope, Counter::Refused).await?;
					LearnOutcome::Refused
				} else {
					if entries >= limits.ledger_entries {
						make_room(&mut tx, scope, limits.ledger_entries).await?;
					}
					sqlx::query(
						"INSERT INTO bayes_learned (scope, digest, spam, tokens, account_id, tokeniser) VALUES ($1, $2, $3, $4, $5, $6)",
					)
					.bind(scope)
					.bind(reading.digest)
					.bind(spam)
					.bind(i32::try_from(reading.tokens.len()).unwrap_or(i32::MAX))
					.bind(account_id)
					.bind(TOKENISER)
					.execute(&mut *tx)
					.await?;
					let (ham, spam_delta) = if spam { (0, 1) } else { (1, 0) };
					adjust(&mut tx, scope, reading.tokens, ham, spam_delta, account_id).await?;
					spend(&mut tx, scope, new_rows, reading.tokens.len()).await?;
					bump(&mut tx, scope, Counter::Learned { spam }).await?;
					LearnOutcome::Learned
				}
			}
		};
		tx.commit().await?;
		Ok(outcome)
	}

	/// The other verdict on a message the ledger holds: the earlier lesson is
	/// taken back with the tokeniser it was counted with, and the new one is
	/// counted with the current one.
	async fn relearn(
		&self,
		tx: &mut Transaction<'_, Postgres>,
		scope: &str,
		account: Account,
		reading: &Reading<'_>,
		spam: bool,
		held: Held<'_>,
	) -> Result<LearnOutcome, sqlx::Error> {
		let limits = self.limits;
		// The other side's lesson is taken back: one message less there.
		let (ham, spam_delta) = if spam { (-1, 1) } else { (1, -1) };
		if held.version == TOKENISER {
			// Only the tokens that were counted are moved back. A cap that
			// changed since gives another set, so the set of that cap is read
			// again from the same text.
			let back = if held.counted == reading.tokens.len() {
				reading.tokens.to_vec()
			} else {
				self.lesson_tokens(reading.text, held.counted)
			};
			let counted = back.len();
			if over_budget(account.spent, counted, &limits) {
				bump(tx, scope, Counter::Throttled).await?;
				return Ok(LearnOutcome::Throttled);
			}
			// A token whose row is gone gets one again, under the cap.
			let new_rows = rows_missing(tx, scope, &back).await?;
			if new_rows > 0 && account.token_rows.saturating_add(new_rows) > limits.token_rows {
				bump(tx, scope, Counter::Refused).await?;
				return Ok(LearnOutcome::Refused);
			}
			adjust(tx, scope, &back, ham, spam_delta, account.account_id).await?;
			sqlx::query(
				"UPDATE bayes_learned SET spam = $3, account_id = COALESCE($4, account_id), learned_at = now() WHERE scope = $1 AND digest = $2",
			)
			.bind(scope)
			.bind(held.digest)
			.bind(spam)
			.bind(account.account_id)
			.execute(&mut **tx)
			.await?;
			spend(tx, scope, new_rows, counted).await?;
			bump(tx, scope, Counter::Relearned { spam }).await?;
			return Ok(LearnOutcome::Relearned);
		}
		// A lesson of the legacy tokeniser: taken back with the legacy tokens of
		// the legacy reading, and the message counted again with the current ones.
		let back = self.lesson_tokens_v1(reading.legacy_text, held.counted);
		let counted = back.len();
		let cost = counted + reading.tokens.len();
		if over_budget(account.spent, cost, &limits) {
			bump(tx, scope, Counter::Throttled).await?;
			return Ok(LearnOutcome::Throttled);
		}
		let new_rows = rows_missing(tx, scope, reading.tokens).await?;
		if new_rows > 0 && account.token_rows.saturating_add(new_rows) > limits.token_rows {
			bump(tx, scope, Counter::Refused).await?;
			return Ok(LearnOutcome::Refused);
		}
		// The totals move on both sides; the old tokens only lose, as the new
		// ones are counted below.
		adjust(tx, scope, &[], ham, spam_delta, account.account_id).await?;
		write_tokens(
			tx,
			scope,
			&back,
			ham.min(0),
			spam_delta.min(0),
			account.account_id,
		)
		.await?;
		let (new_ham, new_spam) = if spam { (0, 1) } else { (1, 0) };
		write_tokens(
			tx,
			scope,
			reading.tokens,
			new_ham,
			new_spam,
			account.account_id,
		)
		.await?;
		sqlx::query(
			"UPDATE bayes_learned SET spam = $3, tokens = $4, tokeniser = $5, digest = $6, \
			 account_id = COALESCE($7, account_id), learned_at = now() \
			 WHERE scope = $1 AND digest = $2",
		)
		.bind(scope)
		.bind(held.digest)
		.bind(spam)
		.bind(i32::try_from(reading.tokens.len()).unwrap_or(i32::MAX))
		.bind(TOKENISER)
		.bind(reading.digest)
		.bind(account.account_id)
		.execute(&mut **tx)
		.await?;
		spend(tx, scope, new_rows, cost).await?;
		bump(tx, scope, Counter::Relearned { spam }).await?;
		Ok(LearnOutcome::Relearned)
	}
}
