//! QUIT commits the deletions. When the backend cannot remove them, QUIT
//! answers `-ERR` and ends the session (RFC 1939 section 6: the update state
//! is entered whether or not the removal succeeds). The messages that could
//! not be removed stay in the maildrop for the next session.

use super::{Backend, Session};
use crate::smtp::auth::tests::base::fixture_password;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

const UID: &str = "0196a6a2-0000-7000-8000-000000000001";

/// Accepts `alice` and lists one message until it is removed. `fail` makes
/// removal refuse; `removed` records a removal that went through.
#[derive(Clone)]
struct Flaky {
	fail: Arc<AtomicBool>,
	removed: Arc<AtomicBool>,
}

impl Flaky {
	fn new(fail: bool) -> Self {
		Self {
			fail: Arc::new(AtomicBool::new(fail)),
			removed: Arc::new(AtomicBool::new(false)),
		}
	}
}

impl Backend for Flaky {
	fn verify(&self, user: &str, pass: &str, _: Option<std::net::IpAddr>) -> Option<String> {
		(user == "alice" && pass == fixture_password()).then(|| "alice".into())
	}
	fn list(&self, _: &str) -> Vec<(String, usize)> {
		if self.removed.load(Ordering::SeqCst) {
			Vec::new()
		} else {
			vec![(UID.into(), 10)]
		}
	}
	fn fetch(&self, _: &str, _: &str) -> Option<Vec<u8>> {
		None
	}
	fn remove(&self, _: &str, _: &[String]) -> std::io::Result<()> {
		if self.fail.load(Ordering::SeqCst) {
			return Err(std::io::Error::other("the archive cannot be written"));
		}
		self.removed.store(true, Ordering::SeqCst);
		Ok(())
	}
}

fn sign_in<B: Backend>(session: &mut Session<B>) {
	assert!(
		session
			.handle_line("USER alice")
			.encode()
			.starts_with(b"+OK")
	);
	assert!(
		session
			.handle_line(&format!("PASS {}", fixture_password()))
			.encode()
			.starts_with(b"+OK")
	);
}

#[test]
fn a_quit_whose_removal_fails_answers_err_and_ends_the_session() {
	let mut session = Session::new(Flaky::new(true));
	sign_in(&mut session);
	assert!(session.handle_line("DELE 1").encode().starts_with(b"+OK"));

	let quit = session.handle_line("QUIT");
	assert_eq!(
		quit.encode(),
		b"-ERR some deleted messages not removed\r\n".to_vec(),
	);
	assert!(
		quit.is_final(),
		"the session ends in the update state even when the removal failed",
	);
}

#[test]
fn a_session_after_a_failed_quit_signs_in_at_once_and_lists_the_messages() {
	let backend = Flaky::new(true);
	let mut first = Session::new(backend.clone());
	sign_in(&mut first);
	assert!(first.handle_line("DELE 1").encode().starts_with(b"+OK"));
	assert!(first.handle_line("QUIT").is_final());

	backend.fail.store(false, Ordering::SeqCst);
	let mut second = Session::new(backend);
	sign_in(&mut second);
	assert_eq!(
		second.handle_line("STAT").encode(),
		b"+OK 1 10\r\n".to_vec()
	);
}
