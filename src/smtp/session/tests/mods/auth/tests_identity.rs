//! Every mechanism keeps the identifier the account held when it signed in,
//! and the session goes on only while the directory names the same one.

use super::super::scram::tests_scram::{b64, reply_code, scram_directory};
use super::super::scram::tests_scram_bans::{decode_server_first, scram_challenge_text};
use super::super::scram::tests_scram_final::client_exchange;
use super::tests_oauth::{auth_directory, bearer_response, verifier_and_key};
use super::*;
use crate::directory_store::AccountId;
use crate::test_support::fixtures;

fn with_id(directory: Arc<Directory>, id: AccountId) -> Arc<Directory> {
	let directory = Arc::try_unwrap(directory).expect("unique directory");
	Arc::new(directory.with_account_ids([("alice".to_string(), id)]))
}

/// The session stays current for the identifier it signed in with, and not
/// for another one or for none under the same name.
fn assert_bound(session: &Session, id: AccountId) {
	assert!(session.identity_is_current(&with_id(auth_directory(), id)));
	assert!(!session.identity_is_current(&with_id(auth_directory(), AccountId::new())));
	assert!(!session.identity_is_current(&auth_directory()));
}

#[test]
fn a_bearer_token_sign_in_keeps_the_identifier() {
	let (verifier, pair, rng) = verifier_and_key();
	let response = bearer_response(&pair, &rng, "alice@example.org");
	let id = AccountId::new();
	let mut session = Session::new("mail.example.org")
		.with_directory(with_id(auth_directory(), id))
		.with_tls_active()
		.with_oauth(verifier);
	session.command_line("EHLO client.example.org");
	let action = session.command_line(&format!("AUTH OAUTHBEARER {response}"));
	assert_eq!(reply_code(&action), 235);
	assert_bound(&session, id);
}

#[test]
fn a_scram_sign_in_keeps_the_identifier() {
	let id = AccountId::new();
	let mut session = Session::new("mail.example.org")
		.with_directory(with_id(scram_directory(), id))
		.with_tls_active()
		.with_scram_nonce(fixtures::nonce());
	session.command_line("EHLO client.example.org");
	let challenge = session.command_line(&format!("AUTH SCRAM-SHA-256 {}", b64("n,,n=alice,r=CN")));
	let server_first = decode_server_first(&scram_challenge_text(&challenge));
	let client = client_exchange(&server_first, fixtures::password());
	assert_eq!(
		reply_code(&session.auth_line(&b64(&client.final_message))),
		334
	);
	assert_eq!(reply_code(&session.auth_line("")), 235);
	assert_bound(&session, id);
}

/// A session that signed in without an identifier (the account of an
/// external directory holds none) goes on while the account holds none, and
/// stops once the account holds one: the account under that name is another
/// one.
#[test]
fn a_session_that_captured_no_identifier_is_not_current_once_the_account_holds_one() {
	let (verifier, pair, rng) = verifier_and_key();
	let response = bearer_response(&pair, &rng, "alice@example.org");
	let mut session = Session::new("mail.example.org")
		.with_directory(auth_directory())
		.with_tls_active()
		.with_oauth(verifier);
	session.command_line("EHLO client.example.org");
	let action = session.command_line(&format!("AUTH OAUTHBEARER {response}"));
	assert_eq!(reply_code(&action), 235);
	assert_eq!(session.authenticated(), Some("alice"));
	// The sign-in captured no identifier, and the account holds none.
	assert!(session.identity_is_current(&auth_directory()));
	// The account holds one now, so the session is not the account's.
	assert!(!session.identity_is_current(&with_id(auth_directory(), AccountId::new())));
}

#[test]
fn an_external_sign_in_keeps_the_identifier() {
	let id = AccountId::new();
	let mut session = Session::new("mail.example.org")
		.with_directory(with_id(auth_directory(), id))
		.with_tls_active();
	session.set_client_identity(Some("alice@example.org".to_string()));
	session.command_line("EHLO client.example.org");
	assert_eq!(reply_code(&session.command_line("AUTH EXTERNAL =")), 235);
	assert_eq!(session.authenticated(), Some("alice"));
	assert_bound(&session, id);
}
