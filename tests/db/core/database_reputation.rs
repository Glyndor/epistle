//! Sender reputation against PostgreSQL: the hourly cap on spam observations,
//! fading on write and on read, and the operator's list, show and reset. They
//! need a real database and skip without `DATABASE_URL`, like the other
//! database tests.

use epistle::config::DatabaseTls;

/// The connection URL, or `None` when no database is configured for this run.
fn database_url() -> Option<String> {
	std::env::var("DATABASE_URL").ok().filter(|u| !u.is_empty())
}

/// A domain no other test uses.
fn fresh_domain(tag: &str) -> String {
	format!("{tag}-{}.example", uuid::Uuid::now_v7())
}

#[tokio::test]
async fn one_source_network_counts_spam_once_an_hour_for_an_identity() {
	use epistle::antispam::reputation::{Outcome, Scope, observe};

	let Some(url) = database_url() else {
		eprintln!("skipping: DATABASE_URL not set");
		return;
	};
	let pool = epistle::db::connect(&url, DatabaseTls::Insecure, 5, None)
		.await
		.expect("connect and migrate");
	let domain = fresh_domain("cap");
	let spam = |network: &str| Outcome::Spam {
		network: network.to_owned(),
	};

	assert!(
		observe(&pool, 30, Scope::Domain, &domain, &spam("192.0.2.0/24"))
			.await
			.expect("first spam")
	);
	assert!(
		!observe(&pool, 30, Scope::Domain, &domain, &spam("192.0.2.0/24"))
			.await
			.expect("second spam from the same network"),
		"a second spam from one network within the hour must not count"
	);
	assert!(
		observe(&pool, 30, Scope::Domain, &domain, &spam("192.0.3.0/24"))
			.await
			.expect("spam from another network"),
		"another network counts"
	);
}

#[tokio::test]
async fn the_hourly_cap_survives_a_restart_of_the_server() {
	use epistle::antispam::reputation::{Outcome, Scope, observe};

	let Some(url) = database_url() else {
		eprintln!("skipping: DATABASE_URL not set");
		return;
	};
	let domain = fresh_domain("restart");
	let spam = Outcome::Spam {
		network: "198.51.100.0/24".to_owned(),
	};
	let before = epistle::db::connect(&url, DatabaseTls::Insecure, 5, None)
		.await
		.expect("connect and migrate");
	assert!(
		observe(&before, 30, Scope::Domain, &domain, &spam)
			.await
			.expect("first spam")
	);
	drop(before);

	// A new process connects again: the cap is still held.
	let after = epistle::db::connect(&url, DatabaseTls::Insecure, 5, None)
		.await
		.expect("connect again");
	assert!(
		!observe(&after, 30, Scope::Domain, &domain, &spam)
			.await
			.expect("spam after a restart")
	);
}

#[tokio::test]
async fn a_tally_fades_when_it_is_written_and_when_it_is_read() {
	use epistle::antispam::reputation::{Outcome, Scope, lookup, observe};

	let Some(url) = database_url() else {
		eprintln!("skipping: DATABASE_URL not set");
		return;
	};
	let pool = epistle::db::connect(&url, DatabaseTls::Insecure, 5, None)
		.await
		.expect("connect and migrate");
	let domain = fresh_domain("fade");
	// Eight accepted messages, last written one half-life ago.
	sqlx::query(
		"INSERT INTO reputation (id, scope, value, ham_count, spam_count, last_seen) \
		 VALUES ($1, 'domain', $2, 8, 0, now() - INTERVAL '30 days')",
	)
	.bind(uuid::Uuid::now_v7())
	.bind(&domain)
	.execute(&pool)
	.await
	.expect("insert an old tally");

	let read = lookup(&pool, 30, Scope::Domain, &domain)
		.await
		.expect("lookup")
		.expect("has history");
	assert_eq!(read.ham, 4, "read: halved after one half-life");

	observe(&pool, 30, Scope::Domain, &domain, &Outcome::Ham)
		.await
		.expect("write");
	let written = lookup(&pool, 30, Scope::Domain, &domain)
		.await
		.expect("lookup")
		.expect("has history");
	assert_eq!(
		written.ham, 5,
		"written: halved, then the new message added"
	);
}

#[tokio::test]
async fn the_operator_lists_shows_and_resets_a_tally() {
	use epistle::antispam::reputation::{Outcome, Scope, list, observe, reset, show};

	let Some(url) = database_url() else {
		eprintln!("skipping: DATABASE_URL not set");
		return;
	};
	let pool = epistle::db::connect(&url, DatabaseTls::Insecure, 5, None)
		.await
		.expect("connect and migrate");
	let domain = fresh_domain("admin");
	observe(&pool, 30, Scope::Domain, &domain, &Outcome::Ham)
		.await
		.expect("record ham");
	observe(
		&pool,
		30,
		Scope::Domain,
		&domain,
		&Outcome::Spam {
			network: "203.0.113.0/24".to_owned(),
		},
	)
	.await
	.expect("record spam");

	let entry = show(&pool, 30, &domain)
		.await
		.expect("show")
		.expect("has history");
	assert_eq!((entry.ham, entry.spam), (1, 1));
	assert_eq!(entry.scope, "domain");

	let page = list(&pool, 30, 500, 0).await.expect("list");
	assert!(page.len() <= 500);

	assert_eq!(reset(&pool, &domain).await.expect("reset").tallies, 1);
	assert!(show(&pool, 30, &domain).await.expect("show").is_none());
	assert!(!reset(&pool, &domain).await.expect("second reset").any());
}

#[tokio::test]
async fn a_reset_of_a_marker_with_no_tally_is_a_removal() {
	use epistle::antispam::reputation::{Removed, reset};

	let Some(url) = database_url() else {
		eprintln!("skipping: DATABASE_URL not set");
		return;
	};
	let pool = epistle::db::connect(&url, DatabaseTls::Insecure, 5, None)
		.await
		.expect("connect and migrate");
	let domain = fresh_domain("marker");
	sqlx::query(
		"INSERT INTO reputation_spam_seen (network, scope, value) VALUES ('203.0.113.0/24', 'domain', $1)",
	)
	.bind(&domain)
	.execute(&pool)
	.await
	.expect("seed a marker");

	let removed = reset(&pool, &domain).await.expect("reset");
	assert_eq!(
		removed,
		Removed {
			tallies: 0,
			markers: 1
		}
	);
	assert!(removed.any());
}

#[tokio::test]
async fn a_move_moves_the_tally_of_its_verified_sender_within_the_days_budget() {
	use epistle::antispam::reputation::{
		MOVES_PER_ACCOUNT_DAY, MoveReputation, adjust_for_move, show,
	};

	let Some(url) = database_url() else {
		eprintln!("skipping: DATABASE_URL not set");
		return;
	};
	let pool = epistle::db::connect(&url, DatabaseTls::Insecure, 5, None)
		.await
		.expect("connect and migrate");
	let domain = fresh_domain("move");
	let settings = MoveReputation {
		half_life_days: 30,
		hostname: "mail.example.org".to_owned(),
		shared: Vec::new(),
	};
	let raw = format!(
		"Authentication-Results: mail.example.org;\r\n\tspf=pass smtp.mailfrom={domain}\r\n\r\nbody\r\n"
	);
	// A message the server verified on arrival: the move into Junk is spam.
	let account = format!("acct-{}", uuid::Uuid::now_v7().simple());
	assert!(
		adjust_for_move(&pool, &settings, &account, raw.as_bytes(), true)
			.await
			.expect("move")
	);
	let tally = show(&pool, 30, &domain)
		.await
		.expect("show")
		.expect("history");
	assert_eq!((tally.ham, tally.spam), (0, 1));

	// A message with no results of the server moves nothing.
	assert!(
		!adjust_for_move(&pool, &settings, &account, b"Subject: x\r\n\r\n", false)
			.await
			.expect("move without results")
	);

	// An account that spent its day's moves moves nothing more.
	let spent = format!("spent-{}", uuid::Uuid::now_v7().simple());
	sqlx::query(
		"INSERT INTO reputation_move_day (account, day, moves) VALUES ($1, CURRENT_DATE, $2)",
	)
	.bind(&spent)
	.bind(MOVES_PER_ACCOUNT_DAY)
	.execute(&pool)
	.await
	.expect("spend the day");
	assert!(
		!adjust_for_move(&pool, &settings, &spent, raw.as_bytes(), false)
			.await
			.expect("move past the budget")
	);
	let tally = show(&pool, 30, &domain)
		.await
		.expect("show")
		.expect("history");
	assert_eq!(tally.ham, 0, "a move past the budget changes nothing");
}

#[tokio::test]
async fn a_sender_is_noted_once_per_domain_and_counted_against_the_threshold() {
	use epistle::antispam::reputation::{note_sender, senders_over};

	let Some(url) = database_url() else {
		eprintln!("skipping: DATABASE_URL not set");
		return;
	};
	let pool = epistle::db::connect(&url, DatabaseTls::Insecure, 5, None)
		.await
		.expect("connect and migrate");
	let domain = fresh_domain("senders");
	for sender in ["a", "b", "a"] {
		note_sender(&pool, &domain, &format!("{sender}@{domain}"))
			.await
			.expect("note");
	}
	let over = senders_over(&pool, 1).await.expect("senders over one");
	assert!(
		over.contains(&(domain.clone(), 2)),
		"two distinct senders: {over:?}"
	);
	let over = senders_over(&pool, 2).await.expect("senders over two");
	assert!(!over.iter().any(|(d, _)| d == &domain));
}

#[tokio::test]
async fn move_lock_wait_is_bounded() {
	use epistle::antispam::reputation::{MoveReputation, adjust_for_move};
	use std::time::Duration;

	let Some(url) = database_url() else {
		eprintln!("skipping: DATABASE_URL not set");
		return;
	};
	let pool = epistle::db::connect(&url, DatabaseTls::Insecure, 5, None)
		.await
		.expect("connect and migrate");
	let domain = fresh_domain("move-wait");
	let settings = MoveReputation {
		half_life_days: 30,
		hostname: "mail.example.org".to_owned(),
		shared: Vec::new(),
	};
	let raw = format!(
		"Authentication-Results: mail.example.org;\r\n\tspf=pass smtp.mailfrom={domain}\r\n\r\nbody\r\n"
	);
	let account = format!("wait-{}", uuid::Uuid::now_v7().simple());
	// Another transaction holds the tally table: the move cannot take its lock.
	let mut holder = pool.begin().await.expect("holder transaction");
	sqlx::query("LOCK TABLE reputation IN ACCESS EXCLUSIVE MODE")
		.execute(&mut *holder)
		.await
		.expect("hold the tally table");
	let outcome = tokio::time::timeout(
		Duration::from_secs(20),
		adjust_for_move(&pool, &settings, &account, raw.as_bytes(), true),
	)
	.await
	.expect("the move gives up within 20 seconds");
	assert!(outcome.is_err(), "a move that cannot lock gives up");
	holder.rollback().await.expect("release the tally table");
	let spent: Option<i64> = sqlx::query_scalar(
		"SELECT moves::bigint FROM reputation_move_day WHERE account = $1 AND day = CURRENT_DATE",
	)
	.bind(&account)
	.fetch_optional(&pool)
	.await
	.expect("read the day's budget");
	assert_eq!(
		spent, None,
		"the budget taken by the failed move is rolled back"
	);
}

#[tokio::test]
async fn concurrent_moves_respect_last_budget_slot() {
	use epistle::antispam::reputation::{
		MOVES_PER_ACCOUNT_DAY, MoveReputation, adjust_for_move, show,
	};

	let Some(url) = database_url() else {
		eprintln!("skipping: DATABASE_URL not set");
		return;
	};
	let pool = epistle::db::connect(&url, DatabaseTls::Insecure, 5, None)
		.await
		.expect("connect and migrate");
	let domain = fresh_domain("move-race");
	let settings = MoveReputation {
		half_life_days: 30,
		hostname: "mail.example.org".to_owned(),
		shared: Vec::new(),
	};
	let raw = format!(
		"Authentication-Results: mail.example.org;\r\n\tspf=pass smtp.mailfrom={domain}\r\n\r\nbody\r\n"
	);
	let account = format!("race-{}", uuid::Uuid::now_v7().simple());
	sqlx::query(
		"INSERT INTO reputation_move_day (account, day, moves) VALUES ($1, CURRENT_DATE, $2)",
	)
	.bind(&account)
	.bind(MOVES_PER_ACCOUNT_DAY - 1)
	.execute(&pool)
	.await
	.expect("one slot left");
	// Two moves race for the last slot: exactly one takes it.
	let (first, second) = tokio::join!(
		adjust_for_move(&pool, &settings, &account, raw.as_bytes(), true),
		adjust_for_move(&pool, &settings, &account, raw.as_bytes(), true),
	);
	let taken = [first.expect("first move"), second.expect("second move")]
		.into_iter()
		.filter(|moved| *moved)
		.count();
	assert_eq!(taken, 1, "exactly one move takes the last slot");
	let spent: i64 = sqlx::query_scalar(
		"SELECT moves::bigint FROM reputation_move_day WHERE account = $1 AND day = CURRENT_DATE",
	)
	.bind(&account)
	.fetch_one(&pool)
	.await
	.expect("read the day's budget");
	assert_eq!(spent, i64::from(MOVES_PER_ACCOUNT_DAY));
	let tally = show(&pool, 30, &domain)
		.await
		.expect("show")
		.expect("history");
	assert_eq!((tally.ham, tally.spam), (0, 1), "the tally moved once");
}

#[tokio::test]
async fn the_moves_spent_today_follow_a_renamed_account() {
	let Some(url) = database_url() else {
		eprintln!("skipping: DATABASE_URL not set");
		return;
	};
	let pool = epistle::db::connect(&url, DatabaseTls::Insecure, 5, None)
		.await
		.expect("connect and migrate");
	let old = format!("acct-{}", uuid::Uuid::now_v7().simple());
	let new = format!("acct-{}", uuid::Uuid::now_v7().simple());
	sqlx::query(
		"INSERT INTO reputation_move_day (account, day, moves) VALUES ($1, CURRENT_DATE, $2)",
	)
	.bind(&old)
	.bind(7_i32)
	.execute(&pool)
	.await
	.expect("seed");
	let store = epistle::antispam::corpus::BayesStore::with_key(pool.clone(), [7; 32]);

	// Run twice, as a rename finished after a stop does.
	for _ in 0..2 {
		store.rename_move_days(&old, &new).await.expect("rename");
	}

	let spent = |account: String| {
		let pool = pool.clone();
		async move {
			sqlx::query_scalar::<_, i64>(
				"SELECT COALESCE(SUM(moves), 0)::bigint FROM reputation_move_day WHERE account = $1",
			)
			.bind(account)
			.fetch_one(&pool)
			.await
			.expect("count")
		}
	};
	assert_eq!(
		spent(old).await,
		0,
		"the next holder of the name starts fresh"
	);
	assert_eq!(
		spent(new.clone()).await,
		7,
		"the account keeps what it spent"
	);

	// The same name twice is no rename: what was spent stays.
	store.rename_move_days(&new, &new).await.expect("same name");
	assert_eq!(spent(new.clone()).await, 7);

	// Removal drops them, so the next holder of the name starts fresh.
	store.forget_move_days(&new).await.expect("removed");
	assert_eq!(spent(new.clone()).await, 0);
}

/// What counts when mail goes through the SMTP server.
#[path = "database_reputation/through_the_server.rs"]
mod through_the_server;
