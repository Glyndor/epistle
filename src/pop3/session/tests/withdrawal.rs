use super::identity::{IdentityBackend, sign_in};
use super::{Backend, Command, Response, Session};
use crate::directory_store::AccountId;
use crate::net::per_account_conn::PerAccountCounter;
use crate::smtp::auth::tests::base::fixture_password;
use crate::smtp::directory::hash_gate::Verdict;
use base64::Engine;
use std::sync::{Arc, Mutex};

fn replaced_session() -> Session<IdentityBackend> {
	let (backend, _) = IdentityBackend::admitted();
	let mut session = Session::new(backend);
	assert!(matches!(sign_in(&mut session), Response::Ok(_)));
	session.backend.replace(Some(AccountId::new()));
	session
}

#[test]
fn transaction_commands_close_after_replacement() {
	for command in [
		Command::Retr(1),
		Command::Top(1, 0),
		Command::Dele(1),
		Command::Rset,
		Command::Noop,
		Command::Uidl(None),
		Command::Capa,
	] {
		let mut session = replaced_session();
		assert_eq!(
			session.handle(command),
			Response::Closing("account no longer available".into())
		);
	}
}

#[test]
fn plain_initial_and_continuation_replacement_close_stat() {
	let encoded = base64::engine::general_purpose::STANDARD
		.encode(format!("\0alice\0{}", fixture_password()));
	let (backend, _) = IdentityBackend::admitted();
	let mut initial = Session::new(backend);
	assert!(matches!(
		initial.handle_line(&format!("AUTH PLAIN {encoded}")),
		Response::Ok(_)
	));
	initial.backend.replace(Some(AccountId::new()));
	assert_eq!(
		initial.handle(Command::Stat),
		Response::Closing("account no longer available".into())
	);

	let (backend, _) = IdentityBackend::admitted();
	let mut continuation = Session::new(backend);
	assert_eq!(
		continuation.handle_line("AUTH PLAIN"),
		Response::Continuation
	);
	assert!(matches!(
		continuation.handle_line(&encoded),
		Response::Ok(_)
	));
	continuation.backend.replace(Some(AccountId::new()));
	assert_eq!(
		continuation.handle(Command::Stat),
		Response::Closing("account no longer available".into())
	);
}

struct AlwaysStale;

impl Backend for AlwaysStale {
	fn verify(&self, user: &str, pass: &str, _: Option<std::net::IpAddr>) -> Option<String> {
		(user == "alice" && pass == fixture_password()).then(|| "alice".into())
	}
	fn session_is_current(&self, _: &str, _: Option<crate::smtp::directory::SignedIn>) -> bool {
		false
	}
	fn list(&self, _: &str) -> Vec<(String, usize)> {
		Vec::new()
	}
	fn fetch(&self, _: &str, _: &str) -> Option<Vec<u8>> {
		None
	}
	fn remove(&self, _: &str, _: &[String]) -> std::io::Result<()> {
		Ok(())
	}
}

#[test]
fn stale_check_does_not_apply_before_sign_in() {
	let mut session = Session::new(AlwaysStale);
	assert!(matches!(
		session.handle(Command::Capa),
		Response::Multiline { .. }
	));
	assert_eq!(
		session.handle(Command::User("alice".into())),
		Response::Ok("send PASS".into())
	);
	assert_eq!(session.handle(Command::Quit), Response::Bye("bye".into()));
}

#[test]
fn closing_during_sign_in_leaves_authorization_state() {
	let (mut backend, _) = IdentityBackend::admitted();
	backend.replace(None);
	backend.missing_is_current = false;
	let mut session = Session::new(backend);
	assert_eq!(
		sign_in(&mut session),
		Response::Closing("account no longer available".into())
	);
	assert_eq!(
		session.handle(Command::Stat),
		Response::Err("authenticate first".into())
	);
}

struct CanonicalName {
	seen: Arc<Mutex<Option<String>>>,
}

impl Backend for CanonicalName {
	fn verify(&self, _: &str, _: &str, _: Option<std::net::IpAddr>) -> Option<String> {
		Some("alice".into())
	}
	fn session_is_current(
		&self,
		account: &str,
		_: Option<crate::smtp::directory::SignedIn>,
	) -> bool {
		*self.seen.lock().expect("account name") = Some(account.into());
		false
	}
	fn list(&self, _: &str) -> Vec<(String, usize)> {
		Vec::new()
	}
	fn fetch(&self, _: &str, _: &str) -> Option<Vec<u8>> {
		None
	}
	fn remove(&self, _: &str, _: &[String]) -> std::io::Result<()> {
		Ok(())
	}
}

#[test]
fn current_check_uses_the_admitted_name() {
	let seen = Arc::new(Mutex::new(None));
	let mut session = Session::new(CanonicalName {
		seen: Arc::clone(&seen),
	});
	session.handle(Command::User("ALICE".into()));
	assert!(matches!(
		session.handle(Command::Pass(fixture_password().into())),
		Response::Closing(_)
	));
	assert_eq!(*seen.lock().expect("account name"), Some("alice".into()));
}

#[test]
fn replacement_closure_releases_the_per_account_slot_when_dropped() {
	let counter = Arc::new(PerAccountCounter::new(1, 1));
	let (backend, _) = IdentityBackend::admitted();
	let mut first = Session::new(backend).with_per_account_counter(Arc::clone(&counter));
	assert!(matches!(sign_in(&mut first), Response::Ok(_)));
	first.backend.replace(Some(AccountId::new()));
	assert!(matches!(first.handle(Command::Stat), Response::Closing(_)));
	drop(first);
	let (backend, _) = IdentityBackend::admitted();
	let mut second = Session::new(backend).with_per_account_counter(counter);
	assert!(matches!(sign_in(&mut second), Response::Ok(_)));
}

struct DefaultBehavior {
	peer: Arc<Mutex<Option<std::net::IpAddr>>>,
}

impl Backend for DefaultBehavior {
	fn verify(&self, _: &str, _: &str, peer: Option<std::net::IpAddr>) -> Option<String> {
		*self.peer.lock().expect("peer") = peer;
		None
	}
	fn list(&self, _: &str) -> Vec<(String, usize)> {
		Vec::new()
	}
	fn fetch(&self, _: &str, _: &str) -> Option<Vec<u8>> {
		None
	}
	fn remove(&self, _: &str, _: &[String]) -> std::io::Result<()> {
		Ok(())
	}
}

#[test]
fn default_identity_passes_peer_and_checked_busy_answer() {
	let peer: std::net::IpAddr = "203.0.113.9".parse().expect("peer");
	let seen = Arc::new(Mutex::new(None));
	let backend = DefaultBehavior {
		peer: Arc::clone(&seen),
	};
	let (verdict, id) = backend.verify_identity("alice", "wrong", Some(peer));
	assert_eq!(verdict, Verdict::Refused);
	assert_eq!(id, None);
	assert_eq!(*seen.lock().expect("peer"), Some(peer));

	struct Busy;
	impl Backend for Busy {
		fn verify(&self, _: &str, _: &str, _: Option<std::net::IpAddr>) -> Option<String> {
			None
		}
		fn verify_checked(&self, _: &str, _: &str, _: Option<std::net::IpAddr>) -> Verdict {
			Verdict::Busy
		}
		fn list(&self, _: &str) -> Vec<(String, usize)> {
			Vec::new()
		}
		fn fetch(&self, _: &str, _: &str) -> Option<Vec<u8>> {
			None
		}
		fn remove(&self, _: &str, _: &[String]) -> std::io::Result<()> {
			Ok(())
		}
	}
	assert_eq!(
		Busy.verify_identity("alice", "pass", Some(peer)).0,
		Verdict::Busy
	);
}
