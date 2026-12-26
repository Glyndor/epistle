//! A sign-in is judged against the directory of the line that carries it: a
//! connection opened before a password change sees the new password, and a
//! SCRAM exchange whose credential, account or protocols change between its
//! first and its last step is refused as a wrong password.

use super::*;
use crate::config::Protocol;
use crate::smtp::directory::Directory;
use crate::smtp::directory::gate_fixture::{OPEN, scram_client_final};
use crate::smtp::scram::{ScramCredentials, ScramStored};
use crate::test_support::fixtures;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;

/// The client-first message after its GS2 header.
const CLIENT_FIRST: &str = "n=alice,r=CN";

/// `alice` with `password` as its password hash, and no SCRAM verifier.
fn alice_without_verifier(password: &str) -> Directory {
	Directory::new(
		["example.org".to_string()],
		[("alice@example.org".to_string(), OPEN.to_string())],
	)
	.with_password_hashes([(
		OPEN.to_string(),
		crate::smtp::auth::tests::base::hash(password),
	)])
}

/// `alice` with `password` as its password hash and a SCRAM verifier of it.
fn alice(password: &str) -> Directory {
	let stored =
		ScramStored::from_credentials(&ScramCredentials::derive(password, fixtures::salt(), 4096));
	alice_without_verifier(password).with_scram([(OPEN.to_string(), stored)])
}

/// A connection opened on `directory`.
fn alice_session(dir: &std::path::Path, directory: Directory) -> Session {
	Session::new("mail.example.org", dir.to_path_buf(), Arc::new(directory))
		.with_scram_nonce(fixtures::nonce())
}

/// Start a SCRAM exchange and return the server-first it is answered with.
fn scram_begin(session: &mut Session) -> String {
	let out = text(&session.command_line(&format!(
		"a AUTHENTICATE SCRAM-SHA-256 {}",
		B64.encode(format!("n,,{CLIENT_FIRST}"))
	)));
	let encoded = out.strip_prefix("+ ").expect("continuation").trim();
	String::from_utf8(B64.decode(encoded).expect("base64")).expect("utf8")
}

/// Answer the exchange with a proof of `password` and return the reply.
fn scram_finish(session: &mut Session, server_first: &str, password: &str) -> String {
	let client_final = scram_client_final(CLIENT_FIRST, server_first, password);
	text(&session.auth_response(&B64.encode(client_final)))
}

/// The reply to a SCRAM exchange with a wrong proof, on an unchanged directory.
fn wrong_password_reply(dir: &std::path::Path) -> String {
	let mut session = alice_session(dir, alice(fixtures::password()));
	let server_first = scram_begin(&mut session);
	scram_finish(&mut session, &server_first, fixtures::wrong_password())
}

#[test]
fn login_after_a_password_change_refuses_the_old_password_and_admits_the_new() {
	let tmp = tempfile::tempdir().expect("tempdir");
	let mut session = alice_session(tmp.path(), alice(fixtures::password()));
	session = session.with_directory(Arc::new(alice(fixtures::second_password())));
	let out = text(&session.command_line(&format!("a LOGIN alice {}", fixtures::password())));
	assert!(out.contains("a NO"), "{out}");
	let out =
		text(&session.command_line(&format!("b LOGIN alice {}", fixtures::second_password())));
	assert!(out.contains("b OK"), "{out}");
}

#[test]
fn authenticate_plain_after_a_password_change_refuses_the_old_password_and_admits_the_new() {
	let tmp = tempfile::tempdir().expect("tempdir");
	let mut session = alice_session(tmp.path(), alice(fixtures::password()));
	let out = text(&session.command_line("a AUTHENTICATE PLAIN"));
	assert!(out.starts_with("+ "), "{out}");
	session = session.with_directory(Arc::new(alice(fixtures::second_password())));
	let old = B64.encode(format!("\0alice\0{}", fixtures::password()));
	let out = text(&session.auth_response(&old));
	assert!(out.contains("a NO"), "{out}");
	let new = B64.encode(format!("\0alice\0{}", fixtures::second_password()));
	let out = text(&session.command_line(&format!("b AUTHENTICATE PLAIN {new}")));
	assert!(out.contains("b OK"), "{out}");
}

#[test]
fn scram_credential_withdrawn_between_the_steps_is_refused() {
	let tmp = tempfile::tempdir().expect("tempdir");
	let mut session = alice_session(tmp.path(), alice(fixtures::password()));
	let server_first = scram_begin(&mut session);
	session = session.with_directory(Arc::new(alice_without_verifier(fixtures::password())));
	let out = scram_finish(&mut session, &server_first, fixtures::password());
	assert_eq!(out, wrong_password_reply(tmp.path()));
	assert!(!session.is_authenticated());
}

#[test]
fn scram_account_suspended_between_the_steps_is_refused() {
	let tmp = tempfile::tempdir().expect("tempdir");
	let mut session = alice_session(tmp.path(), alice(fixtures::password()));
	let server_first = scram_begin(&mut session);
	let suspended = alice(fixtures::password()).with_disabled([OPEN.to_string()]);
	session = session.with_directory(Arc::new(suspended));
	let out = scram_finish(&mut session, &server_first, fixtures::password());
	assert_eq!(out, wrong_password_reply(tmp.path()));
	assert!(!session.is_authenticated());
}

#[test]
fn scram_imap_removed_from_the_protocols_between_the_steps_is_refused() {
	let tmp = tempfile::tempdir().expect("tempdir");
	let mut session = alice_session(tmp.path(), alice(fixtures::password()));
	let server_first = scram_begin(&mut session);
	let narrowed = alice(fixtures::password())
		.with_allowed_protocols([(OPEN.to_string(), vec![Protocol::Smtp])]);
	session = session.with_directory(Arc::new(narrowed));
	let out = scram_finish(&mut session, &server_first, fixtures::password());
	assert_eq!(out, wrong_password_reply(tmp.path()));
	assert!(!session.is_authenticated());
}

#[test]
fn scram_exchange_with_nothing_changed_is_admitted() {
	let tmp = tempfile::tempdir().expect("tempdir");
	let mut session = alice_session(tmp.path(), alice(fixtures::password()));
	let server_first = scram_begin(&mut session);
	session = session.with_directory(Arc::new(alice(fixtures::password())));
	let out = scram_finish(&mut session, &server_first, fixtures::password());
	assert!(out.contains("a OK"), "{out}");
	assert!(session.is_authenticated());
}

#[test]
fn scram_refusal_at_the_last_step_counts_one_failure_as_a_wrong_password_does() {
	let tmp = tempfile::tempdir().expect("tempdir");
	let mut session = alice_session(tmp.path(), alice(fixtures::password()));
	let server_first = scram_begin(&mut session);
	session = session.with_directory(Arc::new(alice_without_verifier(fixtures::password())));
	scram_finish(&mut session, &server_first, fixtures::password());
	assert!(matches!(
		session.state,
		State::NotAuthenticated { login_failures: 1 }
	));
}

#[test]
fn scram_verifier_replaced_between_the_steps_is_refused_even_with_a_valid_proof() {
	// The proof is checked against the verifier the exchange was planned with,
	// so it is valid; the directory now holds a verifier of the same password
	// with another salt and keys, which must not admit it.
	let tmp = tempfile::tempdir().expect("tempdir");
	let mut session = alice_session(tmp.path(), alice(fixtures::password()));
	let server_first = scram_begin(&mut session);
	let other_salt = [7u8; 16];
	let stored = ScramStored::from_credentials(&ScramCredentials::derive(
		fixtures::password(),
		&other_salt,
		4096,
	));
	let replaced =
		alice_without_verifier(fixtures::password()).with_scram([(OPEN.to_string(), stored)]);
	session = session.with_directory(Arc::new(replaced));
	let out = scram_finish(&mut session, &server_first, fixtures::password());
	assert_eq!(out, wrong_password_reply(tmp.path()));
	assert!(!session.is_authenticated());
}
