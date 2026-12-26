//! A SCRAM exchange that finds a strike stripe held by another exchange is
//! answered with the busy reply, and authenticates nobody.

use super::tests_scram::{b64, reply_code};
use super::tests_scram_bans::{decode_server_first, scram_challenge_text};
use super::tests_scram_final::client_exchange;
use super::*;
use crate::config::Protocol;
use crate::smtp::scram::{ScramCredentials, ScramStored};
use crate::test_support::fixtures;

/// The SCRAM directory of the tests, but with no sign-in allowed to queue on
/// a stripe: a stripe that is held turns the next exchange away at once.
fn busy_directory() -> Arc<Directory> {
	let stored = ScramStored::from_credentials(&ScramCredentials::derive(
		fixtures::password(),
		fixtures::salt(),
		4096,
	));
	Arc::new(
		Directory::new(
			["example.org".to_string()],
			[("alice@example.org".to_string(), "alice".to_string())],
		)
		.with_password_hashes([(
			"alice".to_string(),
			crate::smtp::auth::tests::base::hash(fixtures::password()),
		)])
		.with_scram([("alice".to_string(), stored)])
		.with_strike_waiting_limit(0)
		.with_ban_store(Arc::new(
			crate::antispam::bans::tests::base::FakeBanStore::new(
				crate::antispam::bans::BanPolicy::default(),
			),
		)),
	)
}

fn busy_session(directory: &Arc<Directory>) -> Session {
	let mut session = Session::new("mail.example.org")
		.with_directory(Arc::clone(directory))
		.with_tls_active()
		.with_scram_nonce(fixtures::nonce());
	session.command_line("EHLO client.example.org");
	session
}

/// The client-final of an exchange started on `session`, and the client's
/// expectation for it.
fn client_final_of(session: &mut Session) -> String {
	let challenge = session.command_line(&format!("AUTH SCRAM-SHA-256 {}", b64("n,,n=alice,r=CN")));
	assert_eq!(reply_code(&challenge), 334);
	let server_first = decode_server_first(&scram_challenge_text(&challenge));
	client_exchange(&server_first, fixtures::password()).final_message
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_final_that_finds_its_stripe_held_gets_the_busy_reply() {
	let directory = busy_directory();
	let mut session = busy_session(&directory);
	let final_message = client_final_of(&mut session);
	let held = directory
		.hold_scram_strikes("alice", None, None, Protocol::Submission)
		.expect("the stripe is free before the exchange");
	let action = session.auth_line(&b64(&final_message));
	assert_eq!(reply_code(&action), 454);
	assert_eq!(session.authenticated(), None, "no proof is accepted");
	drop(held);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_final_acknowledgement_that_finds_its_stripe_held_gets_the_busy_reply() {
	let directory = busy_directory();
	let mut session = busy_session(&directory);
	let final_message = client_final_of(&mut session);
	let challenge = session.auth_line(&b64(&final_message));
	assert_eq!(reply_code(&challenge), 334);
	let held = directory
		.hold_scram_strikes("alice", None, None, Protocol::Submission)
		.expect("the stripe is free before the acknowledgement");
	let action = session.auth_line("");
	assert_eq!(reply_code(&action), 454);
	assert_eq!(
		session.authenticated(),
		None,
		"the session stays unauthenticated"
	);
	drop(held);
}
