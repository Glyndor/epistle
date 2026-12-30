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
async fn learning_by_a_move_leaves_the_tallies_as_they_were() {
	use epistle::antispam::learning::LearnOutcome;
	use epistle::antispam::reputation::{Outcome, Scope, observe, show};

	let Some(url) = database_url() else {
		eprintln!("skipping: DATABASE_URL not set");
		return;
	};
	let pool = epistle::db::connect(&url, DatabaseTls::Insecure, 5, None)
		.await
		.expect("connect and migrate");
	let domain = fresh_domain("move");
	observe(&pool, 30, Scope::Domain, &domain, &Outcome::Ham)
		.await
		.expect("observe");
	let store = epistle::antispam::corpus::BayesStore::with_key(pool.clone(), [7; 32]);
	let account = format!("acct-{}", uuid::Uuid::now_v7().simple());
	let raw = format!(
		"Authentication-Results: mail.example.org;\r\n\tspf=pass smtp.mailfrom={domain}\r\n\r\ncheap watches offered today\r\n"
	);
	// The lessons a move into Junk and back out of it teach the corpus.
	assert_eq!(
		store
			.learn(&account, raw.as_bytes(), true)
			.await
			.expect("into Junk"),
		LearnOutcome::Learned
	);
	assert_eq!(
		store
			.learn(&account, raw.as_bytes(), false)
			.await
			.expect("out of Junk"),
		LearnOutcome::Relearned
	);
	let tally = show(&pool, 30, &domain)
		.await
		.expect("show")
		.expect("history");
	assert_eq!((tally.ham, tally.spam), (1, 0));
	store.forget_scope(&account).await.expect("cleanup");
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

/// What counts when mail goes through the SMTP server.
#[path = "database_reputation/through_the_server.rs"]
mod through_the_server;
