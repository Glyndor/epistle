//! A QUIT whose removal fails ends the connection with `-ERR`, and the
//! messages stay in the maildrop for the next connection.

use super::guard::exchange;
use super::*;
use crate::smtp::auth::tests::base::fixture_password;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

const UID: &str = "0196a6a2-0000-7000-8000-000000000001";

/// Accepts `alice` and lists one message until a removal goes through.
#[derive(Clone)]
struct Maildrop {
	fail: Arc<AtomicBool>,
	removed: Arc<AtomicBool>,
}

impl Backend for Maildrop {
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

#[tokio::test]
async fn a_quit_whose_removal_fails_closes_the_connection_after_err() {
	let backend = Maildrop {
		fail: Arc::new(AtomicBool::new(true)),
		removed: Arc::new(AtomicBool::new(false)),
	};
	let input = format!(
		"USER alice\r\nPASS {}\r\nDELE 1\r\nQUIT\r\n",
		fixture_password()
	);
	// `exchange` panics if the server does not close the connection in time.
	let seen = exchange(backend, input).await;
	assert!(
		seen.ends_with("-ERR some deleted messages not removed\r\n"),
		"{seen}"
	);
}

#[tokio::test]
async fn a_connection_after_a_failed_quit_lists_the_messages() {
	let backend = Maildrop {
		fail: Arc::new(AtomicBool::new(true)),
		removed: Arc::new(AtomicBool::new(false)),
	};
	let input = format!(
		"USER alice\r\nPASS {}\r\nDELE 1\r\nQUIT\r\n",
		fixture_password()
	);
	let _ = exchange(backend.clone(), input).await;

	backend.fail.store(false, Ordering::SeqCst);
	let input = format!(
		"USER alice\r\nPASS {}\r\nSTAT\r\nQUIT\r\n",
		fixture_password()
	);
	let seen = exchange(backend, input).await;
	assert!(seen.contains("+OK 1 10\r\n"), "{seen}");
}
