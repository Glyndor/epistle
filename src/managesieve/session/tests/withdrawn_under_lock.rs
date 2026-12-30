use super::super::{Backend, Response, Session};
use crate::config::Protocol;
use crate::directory_store::AccountId;
use crate::managesieve::store::ScriptStore;
use crate::smtp::directory::{Directory, SignedIn};
use crate::test_support::fixtures;
use base64::Engine;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// One account whose right to act can be taken away at any moment.
struct Revocable {
	root: PathBuf,
	live: Arc<AtomicBool>,
}

impl Backend for Revocable {
	fn verify(&self, _: &str, _: &str, _: Option<std::net::IpAddr>) -> Option<String> {
		Some("alice".to_string())
	}
	fn verify_identity(
		&self,
		_: &str,
		_: &str,
		_: Option<std::net::IpAddr>,
	) -> Option<(String, Option<SignedIn>)> {
		let signed = Directory::default()
			.with_account_ids([("alice".to_string(), AccountId::new())])
			.signed_in("alice", Protocol::ManageSieve);
		Some(("alice".to_string(), Some(signed)))
	}
	fn session_is_current(&self, _: &str, _: Option<SignedIn>) -> bool {
		self.live.load(Ordering::SeqCst)
	}
	fn store(&self, account: &str) -> ScriptStore {
		ScriptStore::new(&self.root, account)
	}
	fn store_for(&self, account: &str, _: Option<SignedIn>) -> ScriptStore {
		let live = Arc::clone(&self.live);
		self.store(account)
			.only_while(move || live.load(Ordering::SeqCst))
	}
}

#[tokio::test]
async fn a_session_withdrawn_while_it_waits_for_the_scripts_writes_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let live = Arc::new(AtomicBool::new(true));
	let mut session = Session::new(
		Revocable {
			root: dir.path().to_path_buf(),
			live: Arc::clone(&live),
		},
		true,
	);
	let initial = base64::engine::general_purpose::STANDARD
		.encode(format!("\0alice@example.org\0{}", fixtures::password()));
	let answer = session.handle_line(&format!("AUTHENTICATE \"PLAIN\" \"{initial}\""), None);
	assert!(matches!(answer, Response::Ok(_)), "{answer:?}");

	let sieve = std::fs::canonicalize(dir.path())
		.expect("canonical")
		.join("alice")
		.join("sieve");
	let mut held = crate::pause::hold("sieve_scripts_under_lock", &sieve.to_string_lossy());
	let writer = std::thread::spawn(move || {
		session.handle_line("PUTSCRIPT \"late\" {6+}", Some(b"keep;\n".to_vec()))
	});
	assert!(held.reached().await, "the write never took the lock");
	live.store(false, Ordering::SeqCst);
	drop(held);

	let answer = writer.join().expect("writer");
	assert!(matches!(answer, Response::Bye(_)), "{answer:?}");
	assert!(!sieve.join("late.sieve").exists());
}
