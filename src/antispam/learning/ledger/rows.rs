//! The rows one lesson writes besides its own ledger entry: the entry it
//! finds, the token rows it adds, the day's budget and the counters.

use sqlx::{Postgres, Transaction};

/// The row of `digest` in the ledger of `scope`: its verdict, the tokens
/// counted for it and the version of the tokeniser.
pub(super) async fn held_row(
	tx: &mut Transaction<'_, Postgres>,
	scope: &str,
	digest: &str,
) -> Result<Option<(bool, i32, i16)>, sqlx::Error> {
	sqlx::query_as::<_, (bool, i32, i16)>(
		"SELECT spam, tokens, tokeniser FROM bayes_learned WHERE scope = $1 AND digest = $2",
	)
	.bind(scope)
	.bind(digest)
	.fetch_optional(&mut **tx)
	.await
}

/// The token rows `tokens` would add to the account: those not held yet.
pub(super) async fn rows_missing(
	tx: &mut Transaction<'_, Postgres>,
	scope: &str,
	tokens: &[String],
) -> Result<i64, sqlx::Error> {
	let existing: i64 =
		sqlx::query_scalar("SELECT COUNT(*) FROM bayes_token WHERE scope = $1 AND token = ANY($2)")
			.bind(scope)
			.bind(tokens)
			.fetch_one(&mut **tx)
			.await?;
	Ok(i64::try_from(tokens.len()).unwrap_or(i64::MAX) - existing)
}

/// Whether `cost` more tokens would take the account past its day's budget.
pub(super) fn over_budget(spent: i64, cost: usize, limits: &super::super::LearnLimits) -> bool {
	spent.saturating_add(i64::try_from(cost).unwrap_or(i64::MAX)) > limits.tokens_per_day
}

/// Forget the oldest tenth of the account's ledger (at least one message) to
/// make room for a new one. The corpus keeps what those messages taught.
pub(super) async fn make_room(
	tx: &mut Transaction<'_, Postgres>,
	scope: &str,
	ledger_entries: i64,
) -> Result<(), sqlx::Error> {
	let batch = (ledger_entries / 10).max(1);
	let forgotten = sqlx::query(
		"DELETE FROM bayes_learned WHERE scope = $1 AND digest IN \
		 (SELECT digest FROM bayes_learned WHERE scope = $1 ORDER BY learned_at LIMIT $2)",
	)
	.bind(scope)
	.bind(batch)
	.execute(&mut **tx)
	.await?
	.rows_affected();
	sqlx::query("UPDATE bayes_learning SET entries = GREATEST(entries - $2, 0) WHERE scope = $1")
		.bind(scope)
		.bind(i64::try_from(forgotten).unwrap_or(i64::MAX))
		.execute(&mut **tx)
		.await?;
	Ok(())
}

/// Record `new_rows` token rows and `cost` tokens written on today's budget.
pub(super) async fn spend(
	tx: &mut Transaction<'_, Postgres>,
	scope: &str,
	new_rows: i64,
	cost: usize,
) -> Result<(), sqlx::Error> {
	sqlx::query(
		"UPDATE bayes_learning SET token_rows = token_rows + $2, budget_day = CURRENT_DATE, \
		 budget_tokens = CASE WHEN budget_day = CURRENT_DATE THEN budget_tokens + $3 ELSE $3 END, \
		 updated_at = now() WHERE scope = $1",
	)
	.bind(scope)
	.bind(new_rows)
	.bind(i64::try_from(cost).unwrap_or(i64::MAX))
	.execute(&mut **tx)
	.await?;
	Ok(())
}

/// The counters one lesson moves.
#[derive(Clone, Copy)]
pub(super) enum Counter {
	/// A decision that repeated what the ledger held.
	Repeated,
	/// A decision refused because the account held as many token rows as it may.
	Refused,
	/// A decision held back because the account spent its day's tokens.
	Throttled,
	/// A message new to the ledger, on the given side.
	Learned { spam: bool },
	/// A verdict taken back, and the new one on the given side.
	Relearned { spam: bool },
}

/// Add one to the counters `counter` names on the row of `scope`.
pub(super) async fn bump(
	tx: &mut Transaction<'_, Postgres>,
	scope: &str,
	counter: Counter,
) -> Result<(), sqlx::Error> {
	let sql = match counter {
		Counter::Repeated => {
			"UPDATE bayes_learning SET repeated = repeated + 1, updated_at = now() WHERE scope = $1"
		}
		Counter::Refused => {
			"UPDATE bayes_learning SET refused = refused + 1, updated_at = now() WHERE scope = $1"
		}
		Counter::Throttled => {
			"UPDATE bayes_learning SET throttled = throttled + 1, updated_at = now() WHERE scope = $1"
		}
		Counter::Learned { spam: true } => {
			"UPDATE bayes_learning SET spam_learned = spam_learned + 1, entries = entries + 1, \
			 updated_at = now() WHERE scope = $1"
		}
		Counter::Learned { spam: false } => {
			"UPDATE bayes_learning SET ham_learned = ham_learned + 1, entries = entries + 1, \
			 updated_at = now() WHERE scope = $1"
		}
		Counter::Relearned { spam: true } => {
			"UPDATE bayes_learning SET spam_learned = spam_learned + 1, unlearned = unlearned + 1, \
			 updated_at = now() WHERE scope = $1"
		}
		Counter::Relearned { spam: false } => {
			"UPDATE bayes_learning SET ham_learned = ham_learned + 1, unlearned = unlearned + 1, \
			 updated_at = now() WHERE scope = $1"
		}
	};
	sqlx::query(sql).bind(scope).execute(&mut **tx).await?;
	Ok(())
}

/// Move the message totals and the counts of `tokens` by `ham` and `spam`
/// (negative to take a lesson back, never below zero), in two statements
/// whatever the number of tokens.
pub(super) async fn adjust(
	tx: &mut Transaction<'_, Postgres>,
	scope: &str,
	tokens: &[String],
	ham: i64,
	spam: i64,
	account_id: Option<uuid::Uuid>,
) -> Result<(), sqlx::Error> {
	sqlx::query(
		"INSERT INTO bayes_corpus (scope, ham_messages, spam_messages, account_id) \
		 VALUES ($1, GREATEST($2::bigint, 0), GREATEST($3::bigint, 0), $4) \
		 ON CONFLICT (scope) DO UPDATE SET \
		     account_id = COALESCE(EXCLUDED.account_id, bayes_corpus.account_id), \
		     ham_messages = GREATEST(bayes_corpus.ham_messages + $2::bigint, 0), \
		     spam_messages = GREATEST(bayes_corpus.spam_messages + $3::bigint, 0), \
		     updated_at = now()",
	)
	.bind(scope)
	.bind(ham)
	.bind(spam)
	.bind(account_id)
	.execute(&mut **tx)
	.await?;
	write_tokens(tx, scope, tokens, ham, spam, account_id).await
}

/// Move the counts of `tokens` by `ham` and `spam`, without the message
/// totals, in one statement whatever the number of tokens.
pub(super) async fn write_tokens(
	tx: &mut Transaction<'_, Postgres>,
	scope: &str,
	tokens: &[String],
	ham: i64,
	spam: i64,
	account_id: Option<uuid::Uuid>,
) -> Result<(), sqlx::Error> {
	if tokens.is_empty() {
		return Ok(());
	}
	let ids: Vec<uuid::Uuid> = tokens.iter().map(|_| uuid::Uuid::now_v7()).collect();
	sqlx::query(
		"INSERT INTO bayes_token (id, scope, token, ham_count, spam_count, account_id) \
		 SELECT t.id, $2, t.token, GREATEST($3::bigint, 0), GREATEST($4::bigint, 0), $6::uuid \
		 FROM UNNEST($1::uuid[], $5::text[]) AS t(id, token) \
		 ON CONFLICT (scope, token) DO UPDATE SET \
		     account_id = COALESCE(EXCLUDED.account_id, bayes_token.account_id), \
		     ham_count = GREATEST(bayes_token.ham_count + $3::bigint, 0), \
		     spam_count = GREATEST(bayes_token.spam_count + $4::bigint, 0), \
		     updated_at = now()",
	)
	.bind(ids)
	.bind(scope)
	.bind(ham)
	.bind(spam)
	.bind(tokens)
	.bind(account_id)
	.execute(&mut **tx)
	.await?;
	Ok(())
}
