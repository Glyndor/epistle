//! A token of the built-in server opens a mail session only while it is live
//! and holds the scope of the protocol that asks for it; a token of an
//! external provider is judged by its identity alone.

use super::base::{ec_keypair, signed_token};
use super::*;

use crate::api::api_keys::Scope;
use crate::test_support::fixtures;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ring::rand::SystemRandom;
use ring::signature::EcdsaKeyPair;

/// The second the tokens are checked at; they all expire after it.
const NOW: u64 = 1000;

/// The claims of a token of the built-in server: it names an account, and
/// holds the scope of the protocol and the identifier the session is checked
/// against.
fn claims(scope: Option<&str>, jti: Option<&str>) -> serde_json::Value {
	let mut claims = serde_json::json!({
		"iss": "https://idp.example",
		"aud": "mail",
		"sub": "alice",
		"exp": 2000,
	});
	if let Some(scope) = scope {
		claims["scope"] = scope.into();
	}
	if let Some(jti) = jti {
		claims["jti"] = jti.into();
	}
	claims
}

/// The key that signs the tokens of the built-in server, and the verifier
/// that trusts them.
struct Server {
	verifier: OauthVerifier,
	pair: EcdsaKeyPair,
	rng: SystemRandom,
}

impl Server {
	/// A server whose tokens are trusted; their revocation list is `dir`,
	/// when the verifier has one to ask.
	fn new(dir: Option<&std::path::Path>) -> Self {
		let (pair, rng, point) = ec_keypair();
		let mut verifier =
			OauthVerifier::new("https://idp.example", "mail", "ES256", &B64.encode(&point))
				.expect("verifier")
				.with_own_tokens();
		if let Some(dir) = dir {
			verifier = verifier.with_revocations(dir);
		}
		Self {
			verifier,
			pair,
			rng,
		}
	}

	/// Whether a token carrying `claims` opens a session that needs `needed`.
	fn opens(&self, claims: &serde_json::Value, needed: &[Scope]) -> bool {
		let token = signed_token(&self.pair, &self.rng, claims);
		self.verifier.verify_login(&token, NOW, needed).is_some()
	}
}

#[test]
fn a_token_of_the_built_in_server_opens_the_protocols_its_scope_covers() {
	let dir = tempfile::tempdir().expect("tempdir");
	let server = Server::new(Some(dir.path()));
	let jti = fixtures::fresh_secret();

	// Read and write open IMAP.
	assert!(server.opens(
		&claims(Some("read write"), Some(&jti)),
		&[Scope::MailRead, Scope::MailWrite]
	));
	// Send opens SMTP submission.
	assert!(server.opens(&claims(Some("send"), Some(&jti)), &[Scope::Send]));
	// Read alone does not open a session that writes.
	assert!(!server.opens(
		&claims(Some("read"), Some(&jti)),
		&[Scope::MailRead, Scope::MailWrite]
	));
	// Read and write do not open submission.
	assert!(!server.opens(&claims(Some("read write"), Some(&jti)), &[Scope::Send]));
}

#[test]
fn a_token_without_a_scope_or_with_one_epistle_does_not_know_opens_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let server = Server::new(Some(dir.path()));
	let jti = fixtures::fresh_secret();

	// No scope at all.
	assert!(!server.opens(&claims(None, Some(&jti)), &[Scope::MailRead]));
	// A scope of another kind.
	assert!(!server.opens(&claims(Some("admin"), Some(&jti)), &[Scope::MailRead]));
}

#[test]
fn a_token_without_an_identifier_opens_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let server = Server::new(Some(dir.path()));

	assert!(!server.opens(
		&claims(Some("read write"), None),
		&[Scope::MailRead, Scope::MailWrite]
	));
}

#[test]
fn a_revoked_token_opens_nothing_and_another_one_opens_the_session() {
	let dir = tempfile::tempdir().expect("tempdir");
	let revoked = fixtures::fresh_secret();
	let live = fixtures::fresh_secret();
	let hash = crate::api::api_keys::sha256_hash(&revoked);
	std::fs::write(
		dir.path().join("oauth_revocations.json"),
		format!("{{\"revoked\":{{\"{hash}\":2000}}}}"),
	)
	.expect("write revocations");
	let server = Server::new(Some(dir.path()));

	// The revoked token opens nothing.
	assert!(!server.opens(
		&claims(Some("read write"), Some(&revoked)),
		&[Scope::MailRead, Scope::MailWrite]
	));
	// Another token of the same server opens the session.
	assert!(server.opens(
		&claims(Some("read write"), Some(&live)),
		&[Scope::MailRead, Scope::MailWrite]
	));
}

#[test]
fn a_revocation_list_that_does_not_parse_opens_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::write(dir.path().join("oauth_revocations.json"), "not json").expect("write");
	let server = Server::new(Some(dir.path()));
	let jti = fixtures::fresh_secret();

	assert!(!server.opens(
		&claims(Some("read write"), Some(&jti)),
		&[Scope::MailRead, Scope::MailWrite]
	));
}

#[test]
fn a_token_without_a_revocation_list_to_ask_opens_nothing() {
	let server = Server::new(None);
	let jti = fixtures::fresh_secret();

	assert!(!server.opens(
		&claims(Some("read write"), Some(&jti)),
		&[Scope::MailRead, Scope::MailWrite]
	));
}

#[test]
fn a_token_of_an_external_provider_opens_the_session_by_its_identity_alone() {
	let (pair, rng, point) = ec_keypair();
	let verifier = OauthVerifier::new("https://idp.example", "mail", "ES256", &B64.encode(&point))
		.expect("verifier");
	let token = signed_token(
		&pair,
		&rng,
		&serde_json::json!({
			"iss": "https://idp.example",
			"aud": "mail",
			"email": "alice@example.org",
			"email_verified": true,
			"exp": 2000,
		}),
	);

	assert!(
		verifier
			.verify_login(&token, NOW, &[Scope::MailRead, Scope::MailWrite])
			.is_some()
	);
}
