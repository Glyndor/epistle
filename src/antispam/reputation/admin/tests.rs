//! A reset that meets a row held by another transaction. Needs `DATABASE_URL`.

use std::time::{Duration, Instant};

use super::reset;
use crate::antispam::reputation::Scope;
use crate::antispam::reputation::observe::{Outcome, observe};
use crate::config::DatabaseTls;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reset_of_a_row_another_transaction_holds_fails_in_time_and_frees_its_connection() {
	let Some(url) = std::env::var("DATABASE_URL").ok().filter(|u| !u.is_empty()) else {
		eprintln!("skipping: DATABASE_URL not set");
		return;
	};
	let pool = crate::db::connect(&url, DatabaseTls::Insecure, 2, None)
		.await
		.expect("connect and migrate");
	let domain = format!("held-{}.example", uuid::Uuid::now_v7().simple());
	sqlx::query("INSERT INTO reputation (id, scope, value) VALUES ($1, 'domain', $2)")
		.bind(uuid::Uuid::now_v7())
		.bind(&domain)
		.execute(&pool)
		.await
		.expect("insert the tally");

	// The holder keeps the row locked: one of the two connections is taken.
	let mut holder = pool.begin().await.expect("holder transaction");
	sqlx::query(
		"UPDATE reputation SET ham_count = ham_count + 1 WHERE scope = 'domain' AND value = $1",
	)
	.bind(&domain)
	.execute(&mut *holder)
	.await
	.expect("hold the row");

	let started = Instant::now();
	let outcome = reset(&pool, &domain).await;
	let elapsed = started.elapsed();
	assert!(
		outcome.is_err(),
		"a reset must not pass a row another transaction holds"
	);
	assert!(
		elapsed < Duration::from_secs(10),
		"the reset must fail within the request deadline, took {elapsed:?}"
	);

	// The failed reset gave its connection back: the free one is taken at once.
	let free = tokio::time::timeout(Duration::from_secs(2), pool.acquire())
		.await
		.expect("the connection of the failed reset is back in the pool")
		.expect("a connection");
	drop(free);

	holder.rollback().await.expect("release the row");
	sqlx::query("DELETE FROM reputation WHERE scope = 'domain' AND value = $1")
		.bind(&domain)
		.execute(&pool)
		.await
		.expect("remove the tally");
}

/// A reset racing a spam observation of an absent network marker must end
/// either with both rows (observation first, then reset removed both, or
/// reset first, then the observation wrote both) and never with a marker
/// whose counted observation was deleted. Needs `DATABASE_URL`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reset_concurrent_with_new_network_observation() {
	let Some(url) = std::env::var("DATABASE_URL").ok().filter(|u| !u.is_empty()) else {
		eprintln!("skipping: DATABASE_URL not set");
		return;
	};
	let pool = crate::db::connect(&url, DatabaseTls::Insecure, 4, None)
		.await
		.expect("connect and migrate");
	for round in 0..20 {
		let domain = format!("race-{round}-{}.example", uuid::Uuid::now_v7().simple());
		let network = "198.51.100.0/24".to_string();
		let observed = {
			let pool = pool.clone();
			let domain = domain.clone();
			let network = network.clone();
			tokio::spawn(async move {
				observe(
					&pool,
					30,
					Scope::Domain,
					&domain,
					&Outcome::Spam { network },
				)
				.await
			})
		};
		reset(&pool, &domain).await.expect("reset");
		observed
			.await
			.expect("observation task")
			.expect("observation");

		let markers: i64 = sqlx::query_scalar(
			"SELECT count(*) FROM reputation_spam_seen WHERE scope = 'domain' AND value = $1",
		)
		.bind(&domain)
		.fetch_one(&pool)
		.await
		.expect("count markers");
		let tallies: i64 = sqlx::query_scalar(
			"SELECT count(*) FROM reputation WHERE scope = 'domain' AND value = $1",
		)
		.bind(&domain)
		.fetch_one(&pool)
		.await
		.expect("count tallies");
		assert_eq!(
			markers, tallies,
			"round {round}: a surviving marker must keep its counted tally"
		);
		sqlx::query("DELETE FROM reputation WHERE scope = 'domain' AND value = $1")
			.bind(&domain)
			.execute(&pool)
			.await
			.expect("remove the tally");
	}
}
