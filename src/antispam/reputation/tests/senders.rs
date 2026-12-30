//! The per-domain cap on noted senders, under concurrent writers. Needs `DATABASE_URL`.

use crate::antispam::reputation::observe::{SENDERS_PER_DOMAIN, note_sender};
use crate::config::DatabaseTls;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_new_senders_stop_at_the_cap_and_a_known_sender_still_refreshes() {
	let Some(url) = std::env::var("DATABASE_URL").ok().filter(|u| !u.is_empty()) else {
		eprintln!("skipping: DATABASE_URL not set");
		return;
	};
	let pool = crate::db::connect(&url, DatabaseTls::Insecure, 8, None)
		.await
		.expect("connect and migrate");
	let domain = format!("senders-{}.example", uuid::Uuid::now_v7().simple());
	// One below the cap, so that the concurrent writers race for the last slot.
	sqlx::query(
		"INSERT INTO reputation_sender (domain, sender, seen_at) \
		 SELECT $1, 'filler-' || g || '@' || $1, now() FROM generate_series(1, $2) AS g",
	)
	.bind(&domain)
	.bind(SENDERS_PER_DOMAIN - 1)
	.execute(&pool)
	.await
	.expect("fill to one below the cap");

	let writers: Vec<_> = (0..8)
		.map(|i| {
			let pool = pool.clone();
			let domain = domain.clone();
			tokio::spawn(
				async move { note_sender(&pool, &domain, &format!("new-{i}@{domain}")).await },
			)
		})
		.collect();
	for writer in writers {
		writer.await.expect("writer task").expect("note the sender");
	}

	let (count,): (i64,) =
		sqlx::query_as("SELECT count(*) FROM reputation_sender WHERE domain = $1")
			.bind(&domain)
			.fetch_one(&pool)
			.await
			.expect("count the senders");
	assert_eq!(count, SENDERS_PER_DOMAIN);

	// A sender already noted is refreshed even at the cap, and adds no row.
	note_sender(&pool, &domain, &format!("filler-1@{domain}"))
		.await
		.expect("refresh a known sender");
	let (after,): (i64,) =
		sqlx::query_as("SELECT count(*) FROM reputation_sender WHERE domain = $1")
			.bind(&domain)
			.fetch_one(&pool)
			.await
			.expect("count the senders again");
	assert_eq!(after, SENDERS_PER_DOMAIN);

	sqlx::query("DELETE FROM reputation_sender WHERE domain = $1")
		.bind(&domain)
		.execute(&pool)
		.await
		.expect("clean up");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sender_note_waiting_on_a_held_domain_lock_fails_instead_of_hanging() {
	let Some(url) = std::env::var("DATABASE_URL").ok().filter(|u| !u.is_empty()) else {
		eprintln!("skipping: DATABASE_URL not set");
		return;
	};
	let pool = crate::db::connect(&url, DatabaseTls::Insecure, 8, None)
		.await
		.expect("connect and migrate");
	let domain = format!("locked-{}.example", uuid::Uuid::now_v7().simple());
	// Another writer holds the domain's sender lock for the whole attempt.
	let mut holder = pool.begin().await.expect("begin the holder");
	sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
		.bind(format!("reputation-sender:{domain}"))
		.execute(&mut *holder)
		.await
		.expect("hold the lock");

	let started = std::time::Instant::now();
	let result = note_sender(&pool, &domain, &format!("new@{domain}")).await;
	let waited = started.elapsed();
	holder.rollback().await.expect("release the lock");

	assert!(result.is_err(), "the note gives up on the held lock");
	assert!(
		waited < std::time::Duration::from_secs(5),
		"the note returns near lock_timeout, took {waited:?}"
	);
}
