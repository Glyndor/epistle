//! Live-database tests that a user's lesson reads a message the way the SMTP
//! path does: the text a person reads, not the bytes that carry it, with the
//! same cap on tokens. Run only when `DATABASE_URL` is set.

mod learning_support;

use epistle::antispam::corpus::{BayesStore, MAX_TRAIN_TOKENS};
use epistle::antispam::learning::{LearnLimits, LearnOutcome, MAX_LEARN_TOKENS};
use learning_support::*;
use sqlx::PgPool;

const PARTS: &str = "From: a@example.test\r\nSubject: offer\r\nMIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"b1\"\r\n\r\n--b1\r\n\
Content-Type: text/plain; charset=utf-8\r\n\r\nbuy cheap pills discount viagra now\r\n";

/// `PARTS` with an attachment of `words` words that nobody wrote.
fn with_attachment(words: usize) -> Vec<u8> {
	use base64::Engine;
	let filler: String = (0..words).map(|n| format!("zz{n}qq ")).collect();
	let encoded = base64::engine::general_purpose::STANDARD.encode(filler);
	let mut message = String::from(PARTS);
	message.push_str(
		"--b1\r\nContent-Type: application/octet-stream\r\n\
		 Content-Transfer-Encoding: base64\r\n\r\n",
	);
	message.push_str(&encoded);
	message.push_str("\r\n--b1--\r\n");
	message.into_bytes()
}

/// The hashed tokens of a scope, sorted.
async fn tokens_of(pool: &PgPool, scope: &str) -> Vec<String> {
	sqlx::query_scalar("SELECT token FROM bayes_token WHERE scope = $1 ORDER BY token")
		.bind(scope)
		.fetch_all(pool)
		.await
		.expect("tokens")
}

#[tokio::test]
async fn an_attachment_is_not_learned_and_cannot_bury_the_words() {
	let Some((pool, store)) = connect().await else {
		return;
	};
	let (plain, heavy) = (fresh_account(), fresh_account());
	let mut bare = String::from(PARTS);
	bare.push_str("--b1--\r\n");
	store
		.learn(&plain, bare.as_bytes(), true)
		.await
		.expect("bare");
	store
		.learn(&heavy, &with_attachment(4_000), true)
		.await
		.expect("heavy");
	let (bare_rows, heavy_rows) = (
		tokens_of(&pool, &plain).await,
		tokens_of(&pool, &heavy).await,
	);
	assert!(!bare_rows.is_empty(), "the text part was learned");
	assert!(
		heavy_rows == bare_rows,
		"the base64 attachment added no token to the account"
	);
	let stats = store.learning_stats(&heavy).await.expect("stats");
	assert_eq!(stats.token_rows, i64::try_from(bare_rows.len()).unwrap());
	for scope in [&plain, &heavy] {
		store.forget_scope(scope).await.expect("cleanup");
	}
}

#[tokio::test]
async fn text_in_another_charset_is_read_by_the_lesson_as_by_the_server() {
	let Some((pool, store)) = connect().await else {
		return;
	};
	let latin1 = b"Subject: oferta\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=iso-8859-1\r\n\r\ncaf\xe9 gratis ahora\r\n".to_vec();
	let mut utf16 = b"Subject: oferta\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-16\r\n\r\n\xff\xfe".to_vec();
	for unit in "caf\u{e9} gratis ahora\r\n".encode_utf16() {
		utf16.extend_from_slice(&unit.to_le_bytes());
	}
	for (label, message) in [("latin-1", latin1), ("utf-16", utf16)] {
		let (taught, trained) = (fresh_account(), fresh_account());
		store.learn(&taught, &message, true).await.expect("learn");
		store
			.train_message(&trained, &message, true)
			.await
			.expect("train");
		let rows = tokens_of(&pool, &taught).await;
		assert!(!rows.is_empty(), "{label}: the text was learned");
		assert!(
			rows == tokens_of(&pool, &trained).await,
			"{label}: the lesson and the server read the same words"
		);
		for scope in [&taught, &trained] {
			store.forget_scope(scope).await.expect("cleanup");
		}
	}
}

#[tokio::test]
async fn a_lesson_and_the_shared_training_read_a_message_alike() {
	let Some((pool, store)) = connect().await else {
		return;
	};
	let (taught, trained) = (fresh_account(), fresh_account());
	let message = with_attachment(300);
	assert_eq!(
		store.learn(&taught, &message, true).await.expect("learn"),
		LearnOutcome::Learned
	);
	assert!(
		store
			.train_message(&trained, &message, true)
			.await
			.expect("train"),
		"the SMTP path read the message too"
	);
	assert!(
		tokens_of(&pool, &taught).await == tokens_of(&pool, &trained).await,
		"the same rows from the same message"
	);
	assert_eq!(
		totals(&store, &taught).await,
		totals(&store, &trained).await
	);
	for scope in [&taught, &trained] {
		store.forget_scope(scope).await.expect("cleanup");
	}
}

#[tokio::test]
async fn a_lesson_keeps_the_same_tokens_as_the_shared_training_when_the_cap_bites() {
	assert_eq!(
		MAX_LEARN_TOKENS, MAX_TRAIN_TOKENS,
		"a user's lesson and the server's own training share one cap"
	);
	let Some((pool, store)) = connect().await else {
		return;
	};
	let (taught, trained) = (fresh_account(), fresh_account());
	let words: String = (0..MAX_TRAIN_TOKENS + 800)
		.map(|n| format!("wq{n}x "))
		.collect();
	let message = format!("Subject: many words\r\n\r\n{words}\r\n");
	store
		.learn(&taught, message.as_bytes(), false)
		.await
		.expect("learn");
	store
		.train_message(&trained, message.as_bytes(), false)
		.await
		.expect("train");
	let rows = tokens_of(&pool, &taught).await;
	assert_eq!(rows.len(), MAX_TRAIN_TOKENS, "the cap held");
	assert!(
		rows == tokens_of(&pool, &trained).await,
		"the keyed sample is the one the server takes"
	);
	for scope in [&taught, &trained] {
		store.forget_scope(scope).await.expect("cleanup");
	}
}

#[tokio::test]
async fn a_message_read_in_part_is_learned_from_what_was_read() {
	let Some((_, store)) = connect().await else {
		return;
	};
	let store: BayesStore = store.with_learn_limits(LearnLimits::default());
	let account = fresh_account();
	let big = format!(
		"Subject: long\r\n\r\n{}\r\n",
		"filler ".repeat(2_000_000) + "needle token at the very end"
	);
	assert_eq!(
		store
			.learn(&account, big.as_bytes(), true)
			.await
			.expect("lesson"),
		LearnOutcome::Learned
	);
	let stats = store.learning_stats(&account).await.expect("stats");
	assert!(
		stats.token_rows <= i64::try_from(MAX_TRAIN_TOKENS).unwrap(),
		"{} rows from a message of 14 MB",
		stats.token_rows
	);
	store.forget_scope(&account).await.expect("cleanup");
}

/// A message of spam in `script`, with a number that makes it its own message.
fn script_message(script: &str, spam: bool, n: usize) -> Vec<u8> {
	let verdict = if spam { "offer" } else { "agenda" };
	format!("Subject: {verdict}\r\n\r\n{script}{n}\r\n").into_bytes()
}

#[tokio::test]
async fn chinese_and_thai_lessons_move_the_score_of_the_same_script() {
	let Some((_pool, store)) = connect().await else {
		return;
	};
	for (script, spam_words) in [
		(
			"限时优惠免费领取现金红包点击链接立即参加",
			"限时优惠免费领取",
		),
		("โปรโมชั่นพิเศษลดราคาทันทีคลิกที่นี่", "โปรโมชั่นพิเศษ"),
	] {
		let account = fresh_account();
		for n in 0..6 {
			let raw = script_message(spam_words, true, n);
			assert_eq!(
				store.learn(&account, &raw, true).await.expect("spam"),
				LearnOutcome::Learned
			);
			// A number on its own is not a word of the message, so it is joined
			// to one to make each lesson its own.
			let raw = script_message(&format!("{OTHER_WORDS}item"), false, n);
			assert_eq!(
				store.learn(&account, &raw, false).await.expect("ham"),
				LearnOutcome::Learned
			);
		}
		let unseen = format!("Subject: x\r\n\r\n{script}99\r\n");
		let spam_score = store
			.score_message(&account, unseen.as_bytes())
			.await
			.expect("score");
		let ham_score = store.score_message(&account, OTHER).await.expect("score");
		assert!(
			spam_score > 0.5 && spam_score > ham_score,
			"{script}: spam {spam_score} against ham {ham_score}"
		);
		store.forget_scope(&account).await.expect("cleanup");
	}
}

const OTHER_WORDS: &str = "meeting notes agenda project review ";

#[tokio::test]
async fn a_lesson_of_the_legacy_tokeniser_is_taken_back_with_it() {
	let Some((pool, store)) = connect().await else {
		return;
	};
	let account = fresh_account();
	assert_eq!(
		store.learn(&account, SPAM, true).await.expect("spam"),
		LearnOutcome::Learned
	);
	let (_, spam_tokens, rows) = token_sums(&pool, &account).await;
	// A row of the legacy tokeniser, as a row written before the column holds
	// it. SPAM is Latin, so both readings give it the same tokens.
	sqlx::query("UPDATE bayes_learned SET tokeniser = 1 WHERE scope = $1")
		.bind(&account)
		.execute(&pool)
		.await
		.expect("legacy row");
	assert_eq!(
		store.learn(&account, SPAM, false).await.expect("ham"),
		LearnOutcome::Relearned
	);
	assert_eq!(totals(&store, &account).await, (1, 0));
	assert_eq!(token_sums(&pool, &account).await, (spam_tokens, 0, rows));
	let version: i16 = sqlx::query_scalar("SELECT tokeniser FROM bayes_learned WHERE scope = $1")
		.bind(&account)
		.fetch_one(&pool)
		.await
		.expect("version");
	assert_eq!(
		version, 2,
		"the relearned row is counted with the current tokeniser"
	);
	assert_eq!(
		store.learn(&account, SPAM, false).await.expect("again"),
		LearnOutcome::Repeated
	);
	store.forget_scope(&account).await.expect("cleanup");
}

/// The legacy reading drops the whole run of this message, so it reads only
/// the header of it; the present reading cuts the run in pairs.
const WIDE: &[u8] = "Subject: x\r\n\r\n日本語日本語日本語日本語\r\n".as_bytes();

/// The same header with no body: what the legacy reading makes of `WIDE`.
const WIDE_AS_LEGACY: &[u8] = b"Subject: x\r\n\r\n\r\n";

/// The digest and tokeniser version of every ledger row of the scope.
async fn rows_of(pool: &PgPool, scope: &str) -> Vec<(String, i16)> {
	sqlx::query_as("SELECT digest, tokeniser FROM bayes_learned WHERE scope = $1")
		.bind(scope)
		.fetch_all(pool)
		.await
		.expect("ledger rows")
}

#[tokio::test]
async fn a_legacy_row_of_an_unspaced_message_is_found_and_counted_again_on_a_new_verdict() {
	let Some((pool, store)) = connect().await else {
		return;
	};
	let (account, present) = (fresh_account(), fresh_account());
	// The row as the legacy tokeniser left it: its digest and its one token.
	assert_eq!(
		store
			.learn(&account, WIDE_AS_LEGACY, true)
			.await
			.expect("seed"),
		LearnOutcome::Learned
	);
	sqlx::query("UPDATE bayes_learned SET tokeniser = 1 WHERE scope = $1")
		.bind(&account)
		.execute(&pool)
		.await
		.expect("legacy row");
	let legacy = rows_of(&pool, &account).await;
	assert_eq!(token_sums(&pool, &account).await, (0, 1, 1));

	assert_eq!(
		store.learn(&account, WIDE, true).await.expect("same"),
		LearnOutcome::Repeated
	);
	assert_eq!(rows_of(&pool, &account).await, legacy);
	assert_eq!(token_sums(&pool, &account).await, (0, 1, 1));

	assert_eq!(
		store.learn(&account, WIDE, false).await.expect("opposite"),
		LearnOutcome::Relearned
	);
	// The same message on another account gives the present digest.
	store.learn(&present, WIDE, false).await.expect("present");
	let relearned = rows_of(&pool, &account).await;
	assert_eq!(relearned, rows_of(&pool, &present).await);
	assert_eq!(relearned.len(), 1);
	assert_eq!(relearned[0].1, 2);
	assert_ne!(relearned[0].0, legacy[0].0);
	// The legacy token left the spam side; the four present ones are ham.
	assert_eq!(totals(&store, &account).await, (1, 0));
	assert_eq!(token_sums(&pool, &account).await, (4, 0, 4));

	assert_eq!(
		store.learn(&account, WIDE, false).await.expect("again"),
		LearnOutcome::Repeated
	);
	for scope in [&account, &present] {
		store.forget_scope(scope).await.expect("cleanup");
	}
}

#[tokio::test]
async fn a_new_lesson_records_the_present_tokeniser() {
	let Some((pool, store)) = connect().await else {
		return;
	};
	let account = fresh_account();
	assert_eq!(
		store.learn(&account, WIDE, true).await.expect("learn"),
		LearnOutcome::Learned
	);
	let rows = rows_of(&pool, &account).await;
	assert_eq!(rows.len(), 1);
	assert_eq!(rows[0].1, 2);
	store.forget_scope(&account).await.expect("cleanup");
}

/// A row under the digest of the legacy reading that the present tokeniser
/// wrote is the lesson of another message.
#[tokio::test]
async fn a_present_row_under_the_legacy_digest_is_another_message() {
	let Some((pool, store)) = connect().await else {
		return;
	};
	for verdict in [true, false] {
		let account = fresh_account();
		assert_eq!(
			store
				.learn(&account, WIDE_AS_LEGACY, true)
				.await
				.expect("other"),
			LearnOutcome::Learned
		);
		assert_eq!(
			store.learn(&account, WIDE, verdict).await.expect("wide"),
			LearnOutcome::Learned
		);
		assert_eq!(rows_of(&pool, &account).await.len(), 2);
		store.forget_scope(&account).await.expect("cleanup");
	}
}

#[tokio::test]
async fn a_present_row_under_the_legacy_digest_leaves_the_row_cap_in_force() {
	let Some((pool, store)) = connect().await else {
		return;
	};
	let account = fresh_account();
	store
		.learn(&account, WIDE_AS_LEGACY, true)
		.await
		.expect("other");
	let (_, _, rows) = token_sums(&pool, &account).await;
	let capped = store.with_learn_limits(LearnLimits {
		token_rows: rows,
		..LearnLimits::default()
	});
	assert_eq!(
		capped.learn(&account, WIDE, true).await.expect("wide"),
		LearnOutcome::Refused
	);
	capped.forget_scope(&account).await.expect("cleanup");
}

/// Taking a verdict back writes again the rows of its tokens that are gone,
/// and those count against the cap as any new row does.
#[tokio::test]
async fn a_new_verdict_that_would_add_rows_past_the_cap_is_refused() {
	let Some((pool, store)) = connect().await else {
		return;
	};
	let account = fresh_account();
	store.learn(&account, SPAM, true).await.expect("spam");
	let (_, _, rows) = token_sums(&pool, &account).await;
	sqlx::query(
		"DELETE FROM bayes_token WHERE scope = $1 AND token = \
		 (SELECT token FROM bayes_token WHERE scope = $1 LIMIT 1)",
	)
	.bind(&account)
	.execute(&pool)
	.await
	.expect("one row gone");
	let capped = store.with_learn_limits(LearnLimits {
		token_rows: rows,
		..LearnLimits::default()
	});
	assert_eq!(
		capped.learn(&account, SPAM, false).await.expect("ham"),
		LearnOutcome::Refused
	);
	capped.forget_scope(&account).await.expect("cleanup");
}
