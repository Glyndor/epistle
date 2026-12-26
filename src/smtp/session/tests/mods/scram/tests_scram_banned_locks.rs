//! The strike locks of a SCRAM exchange for a banned login: the exchange waits
//! with the locks of the account behind the login as well as with its own, and
//! exchanges of one account that cross run to the end.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use super::tests_scram_bans::scram_directory_with_ban_store;
use crate::antispam::bans::BanPolicy;
use crate::antispam::bans::tests::base::FakeBanStore;
use crate::config::Protocol;
use crate::smtp::directory::ScramRefusal;

/// The client whose login is banned.
const NETWORK: &str = "203.0.113.70";
/// A client that signs in for the account itself.
const OTHER_NETWORK: &str = "198.51.100.71";

fn address(text: &str) -> Option<IpAddr> {
	Some(text.parse().expect("address"))
}

/// A banned login for `alice` waits for the strike locks of `alice`, the account
/// it resolves to, which a sign-in of that account holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_banned_login_waits_for_the_strike_locks_of_the_account_behind_it() {
	let store = FakeBanStore::new(BanPolicy::default());
	let directory = scram_directory_with_ban_store(Arc::new(store), None);
	let held = directory
		.hold_scram_strikes("alice", None, address(OTHER_NETWORK), Protocol::Submission)
		.expect("the strike locks are free before the sign-in");
	let worker_directory = Arc::clone(&directory);
	let worker = tokio::task::spawn_blocking(move || {
		let acquired = worker_directory.hold_scram_strikes(
			"alice",
			Some(&ScramRefusal::Banned),
			address(NETWORK),
			Protocol::Submission,
		);
		acquired.is_ok()
	});
	tokio::time::sleep(Duration::from_millis(300)).await;
	assert!(
		!worker.is_finished(),
		"the banned login does not wait for the locks of the account behind it"
	);
	drop(held);
	assert!(
		worker.await.expect("banned exchange"),
		"the banned login gets its locks once they are free"
	);
}

/// Two exchanges of `alice` cross, one banned and one for the account itself,
/// and both run to the end: the stripes are taken in one order, so neither
/// waits on the other for ever.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_crossed_scram_exchanges_of_one_account_both_finish() {
	let store = FakeBanStore::new(BanPolicy::default());
	let directory = scram_directory_with_ban_store(Arc::new(store), None);
	let banned_directory = Arc::clone(&directory);
	let banned = tokio::task::spawn_blocking(move || {
		for _ in 0..50 {
			let held = banned_directory.hold_scram_strikes(
				"alice",
				Some(&ScramRefusal::Banned),
				address(NETWORK),
				Protocol::Submission,
			);
			assert!(held.is_ok(), "a banned exchange is not turned away");
		}
	});
	let account_directory = Arc::clone(&directory);
	let account = tokio::task::spawn_blocking(move || {
		for _ in 0..50 {
			let held = account_directory.hold_scram_strikes(
				"alice",
				None,
				address(OTHER_NETWORK),
				Protocol::Submission,
			);
			assert!(held.is_ok(), "a sign-in of the account is not turned away");
		}
	});
	let finished = tokio::time::timeout(Duration::from_secs(20), async {
		banned.await.expect("banned exchanges");
		account.await.expect("sign-ins");
	})
	.await;
	assert!(finished.is_ok(), "the crossed exchanges wait on each other");
}
