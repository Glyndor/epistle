//! The identifier a session checks against after it signs in again: the one
//! of the last sign-in, not the one of the first.

use super::super::super::store::ScriptStore;
use super::{Backend, Response, Session};
use crate::config::Protocol;
use crate::directory_store::AccountId;
use crate::managesieve::command::Command;
use crate::smtp::directory::{Directory, SignedIn};
use crate::test_support::fixtures;
use base64::Engine;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// Each pair is an account and the identifier the session asked about.
type Asked = Arc<Mutex<Vec<(String, Option<SignedIn>)>>>;

/// What a sign-in as `account`, holding `id`, reads from the directory.
fn signed_as(id: AccountId, account: &str) -> SignedIn {
	Directory::default()
		.with_account_ids([(account.to_string(), id)])
		.signed_in(account, Protocol::ManageSieve)
}

/// A backend that gives every account its own identifier and records what
/// the session asked about the account it holds.
struct Identified {
	/// The root the script stores live under.
	root: PathBuf,
	/// The identifier alice holds.
	alice: AccountId,
	/// The identifier bob holds.
	bob: AccountId,
	/// What the session asked about the account it holds.
	asked: Asked,
}

impl Identified {
	/// The identifier `account` holds.
	fn id(&self, account: &str) -> AccountId {
		if account == "alice" {
			self.alice
		} else {
			self.bob
		}
	}
}

impl Backend for Identified {
	fn verify(&self, authcid: &str, password: &str, _: Option<std::net::IpAddr>) -> Option<String> {
		let account = match authcid {
			"alice@example.org" => "alice",
			"bob@example.org" => "bob",
			_ => return None,
		};
		(password == fixtures::password()).then(|| account.to_string())
	}
	fn verify_identity(
		&self,
		authcid: &str,
		password: &str,
		peer_ip: Option<std::net::IpAddr>,
	) -> Option<(String, Option<SignedIn>)> {
		self.verify(authcid, password, peer_ip).map(|account| {
			let signed = signed_as(self.id(&account), &account);
			(account, Some(signed))
		})
	}
	fn session_is_current(&self, account: &str, signed_in_as: Option<SignedIn>) -> bool {
		self.asked
			.lock()
			.expect("asked")
			.push((account.to_string(), signed_in_as));
		true
	}
	fn store(&self, account: &str) -> ScriptStore {
		ScriptStore::new(&self.root, account)
	}
}

/// The SASL PLAIN initial response for `authcid`.
fn plain(authcid: &str) -> String {
	base64::engine::general_purpose::STANDARD
		.encode(format!("\0{authcid}\0{}", fixtures::password()))
}

#[test]
fn the_identity_check_uses_the_identifier_of_the_last_sign_in() {
	let dir = tempfile::tempdir().expect("tempdir");
	let alice = AccountId::new();
	let bob = AccountId::new();
	let asked = Arc::new(Mutex::new(Vec::new()));
	let backend = Identified {
		root: dir.path().to_path_buf(),
		alice,
		bob,
		asked: Arc::clone(&asked),
	};
	let mut session = Session::new(backend, true);
	// Sign in as alice.
	assert_eq!(
		session.handle(Command::Authenticate {
			mechanism: "PLAIN".to_string(),
			initial: Some(plain("alice@example.org")),
		}),
		Response::Ok(Some("Authenticated.".to_string()))
	);
	session.handle_line("NOOP", None);
	// Sign out, and in again as bob.
	assert_eq!(session.handle(Command::Unauthenticate), Response::Ok(None));
	assert_eq!(
		session.handle(Command::Authenticate {
			mechanism: "PLAIN".to_string(),
			initial: Some(plain("bob@example.org")),
		}),
		Response::Ok(Some("Authenticated.".to_string()))
	);
	session.handle_line("NOOP", None);
	let asked = asked.lock().expect("asked").clone();
	assert_eq!(
		asked,
		vec![
			("alice".to_string(), Some(signed_as(alice, "alice"))),
			("bob".to_string(), Some(signed_as(bob, "bob")))
		],
		"the session must check the identifier of the account that signed in last"
	);
}
