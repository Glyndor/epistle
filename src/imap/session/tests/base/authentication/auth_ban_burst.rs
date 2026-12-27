//! A burst of IMAP SCRAM proofs for one account is counted one at a time: the
//! ban question, the proof and the strike of each exchange run under the strike
//! locks, so the guesses that come after the one that earns a ban meet the ban.
//!
//! Every exchange gets its continuation before any client-final is sent, so all
//! of them pass the client-first question while no strike has landed. The fake
//! store answers slowly, which keeps that window open for the whole burst.
//!
//! A login the rules refuse takes the same strike locks, under the name it
//! presents, so it waits in the same line as a real login and gets the same
//! answer.

use std::path::PathBuf;
use std::sync::{Arc, Barrier};
use std::time::Duration;

use super::auth_bans::{decode_server_first, scram_directory_with_ban_store, valid_client_final};
use super::text;
use super::*;
use crate::antispam::bans::tests::base::FakeBanStore;
use crate::antispam::bans::{self, BanPolicy};
use crate::config::Protocol;
use crate::smtp::directory::{Directory, ScramRefusal};
use crate::test_support::fixtures;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;

/// The client that sends the burst.
const NETWORK: &str = "203.0.113.94";
/// A client that is not part of the burst.
const OTHER_NETWORK: &str = "198.51.100.95";
const BURST: usize = 20;

fn new_session(dir: &std::path::Path, directory: Arc<Directory>, network: &str) -> Session {
	let mut session = Session::new("mail.example.org", dir.to_path_buf(), directory)
		.with_scram_nonce(fixtures::nonce());
	session.set_peer_ip(Some(network.parse().expect("peer")));
	session
}

/// Start an exchange for `alice` and return the server-first message it is
/// challenged with.
fn challenge(session: &mut Session) -> String {
	challenge_as(session, "alice")
}

/// Start an exchange for `login` and return the server-first message it is
/// challenged with.
fn challenge_as(session: &mut Session, login: &str) -> String {
	let line = format!("n,,n={login},r=CN");
	let out = session.command_line(&format!(
		"a AUTHENTICATE SCRAM-SHA-256 {}",
		B64.encode(&line)
	));
	assert!(out.collect_auth, "expected a continuation challenge");
	decode_server_first(&text(&out))
}

/// One wrong guess: the challenge, a wait until the whole burst is challenged,
/// then the client-final. Returns the answer to that client-final.
fn guess(dir: &std::path::Path, directory: Arc<Directory>, start: &Barrier) -> String {
	let mut session = new_session(dir, directory, NETWORK);
	let server_first = challenge(&mut session);
	let client_final =
		valid_client_final("n=alice,r=CN", &server_first, fixtures::wrong_password());
	start.wait();
	text(&session.auth_response(&B64.encode(&client_final)))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_burst_of_scram_proofs_for_one_account_is_verified_up_to_the_threshold_only() {
	let tmp = tempfile::tempdir().expect("tempdir");
	let store = FakeBanStore::new(BanPolicy::default()).with_delay(Duration::from_millis(30));
	let directory = scram_directory_with_ban_store(Arc::new(store.clone()), None);
	let start = Arc::new(Barrier::new(BURST));
	let tasks: Vec<_> = (0..BURST)
		.map(|_| {
			let (dir, directory, start) = (
				tmp.path().to_path_buf(),
				Arc::clone(&directory),
				Arc::clone(&start),
			);
			tokio::task::spawn_blocking(move || guess(&dir, directory, &start))
		})
		.collect();
	for task in tasks {
		let out = task.await.expect("guess task");
		assert!(out.contains("a NO"), "a wrong proof is refused: {out}");
	}

	let client: std::net::IpAddr = NETWORK.parse().expect("address");
	let pair = bans::subject_pair("alice", Some(client));
	let limit = BanPolicy::default().threshold_for(&pair) as usize;
	assert_eq!(
		store.failure_count(&pair, 0),
		limit,
		"the proofs are verified up to the pair limit and the rest meet the ban"
	);

	// The control: a right password from a network outside the burst is not held
	// back by it, the account having its own, larger limit.
	let mut owner = new_session(tmp.path(), directory, OTHER_NETWORK);
	let server_first = challenge(&mut owner);
	let client_final = valid_client_final("n=alice,r=CN", &server_first, fixtures::password());
	let out = text(&owner.auth_response(&B64.encode(&client_final)));
	assert!(
		out.contains("a OK"),
		"a right proof from another network still signs in after the burst: {out}"
	);
}

/// Run a wrong-password exchange for `login` on a worker thread while the test
/// holds the strike locks that exchange takes, and return its answer once they
/// are released. The exchange must still be waiting while they are held.
async fn answer_once_released(
	dir: PathBuf,
	directory: Arc<Directory>,
	login: &'static str,
	refusal: Option<ScramRefusal>,
) -> String {
	let client: std::net::IpAddr = NETWORK.parse().expect("address");
	let held = directory
		.hold_scram_strikes(login, refusal.as_ref(), Some(client), Protocol::Imaps)
		.expect("the strike locks are free before the exchange starts");
	let worker_directory = Arc::clone(&directory);
	let worker = tokio::task::spawn_blocking(move || {
		let mut session = new_session(&dir, worker_directory, NETWORK);
		let server_first = challenge_as(&mut session, login);
		let client_final = valid_client_final(
			&format!("n={login},r=CN"),
			&server_first,
			fixtures::wrong_password(),
		);
		text(&session.auth_response(&B64.encode(&client_final)))
	});
	tokio::time::sleep(Duration::from_millis(300)).await;
	assert!(
		!worker.is_finished(),
		"the exchange for {login} waits for the strike locks it shares with the burst"
	);
	drop(held);
	worker.await.expect("exchange task")
}

/// A login nobody holds is refused at client-final, since no account answers to
/// it. Its exchange takes the strike locks of the name it presents, so it waits
/// behind them as a real account's exchange does, and both get the same answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_login_waits_for_its_strike_locks_and_answers_as_a_real_one_does() {
	let tmp = tempfile::tempdir().expect("tempdir");
	let store = FakeBanStore::new(BanPolicy::default());
	let directory = scram_directory_with_ban_store(Arc::new(store), None);
	let real = answer_once_released(
		tmp.path().to_path_buf(),
		Arc::clone(&directory),
		"alice",
		None,
	)
	.await;
	let refused = answer_once_released(
		tmp.path().to_path_buf(),
		directory,
		"nobody",
		Some(ScramRefusal::Denied { account: None }),
	)
	.await;
	assert!(real.contains("a NO"), "a wrong proof is refused: {real}");
	assert_eq!(refused, real, "a refused login answers as a real one does");
}
