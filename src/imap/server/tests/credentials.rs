//! Over a real socket: a change of credentials ends a signed-in session, idle
//! or not, and any other change leaves it open.

use super::*;
use crate::directory_store::AccountStore;
use crate::test_support::sessions::{self, CHANGES, Change, TICK, UNRELATED, read_until};
use crate::test_support::{accounts, fixtures};

use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

const WITHDRAWN: &str = "* BYE account no longer available";

/// A session of `alice` on a real socket, signed in with `secret`, with INBOX
/// selected.
async fn session(
	dir: &std::path::Path,
	store: &AccountStore,
	secret: &str,
) -> TlsStream<TcpStream> {
	let (acceptor, cert) = crate::tls::test_support::acceptor_and_cert();
	let server = Server::new(
		"mail.example.org",
		dir.to_path_buf(),
		store.handle(),
		acceptor,
		TlsMode::Implicit,
	)
	.with_credential_tick(TICK);
	let (client, accepted) = sessions::pair().await;
	tokio::spawn(async move { server.handle(accepted, None).await });
	let mut tls = sessions::tls(client, cert).await;
	read_until(&mut tls, "IMAP4rev2 ready").await;
	send(&mut tls, &format!("a1 LOGIN alice {secret}\r\n")).await;
	read_until(&mut tls, "a1 OK").await;
	send(&mut tls, "a2 SELECT INBOX\r\n").await;
	read_until(&mut tls, "a2 OK").await;
	tls
}

async fn send(tls: &mut TlsStream<TcpStream>, line: &str) {
	tls.write_all(line.as_bytes()).await.expect("send");
}

/// The session still answers several ticks after a change.
async fn goes_on(tls: &mut TlsStream<TcpStream>) {
	tokio::time::sleep(TICK * 4).await;
	send(tls, "n1 NOOP\r\n").await;
	let reply = read_until(tls, "n1 ").await;
	assert!(reply.contains("n1 OK") && !reply.contains("BYE"), "{reply}");
}

async fn ends(tls: &mut TlsStream<TcpStream>, what: &str) {
	let seen = sessions::until_closed(tls, what).await;
	assert!(seen.contains(WITHDRAWN), "{what}: {seen}");
}

#[tokio::test]
async fn every_change_of_credentials_ends_a_session() {
	for change in CHANGES {
		let dir = tempfile::tempdir().expect("tempdir");
		let store = accounts::store(dir.path(), &["alice", "bob"]);
		change.prepare(&store);
		let secret = change.secret(&store);
		let mut tls = session(dir.path(), &store, &secret).await;
		goes_on(&mut tls).await;
		change.apply(&store);
		ends(&mut tls, &format!("IMAP {change:?}")).await;
	}
}

#[tokio::test]
async fn a_change_of_credentials_ends_an_idle() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = accounts::store(dir.path(), &["alice"]);
	let mut tls = session(dir.path(), &store, fixtures::password()).await;
	send(&mut tls, "a3 IDLE\r\n").await;
	read_until(&mut tls, "+ ").await;
	Change::Password.apply(&store);
	ends(&mut tls, "IMAP IDLE").await;
}

#[tokio::test]
async fn a_revoked_app_password_ends_its_session_and_no_other() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = accounts::store(dir.path(), &["alice"]);
	let laptop = sessions::app_password(&store, "alice", "laptop");
	let phone = sessions::app_password(&store, "alice", "phone");
	let mut by_laptop = session(dir.path(), &store, &laptop).await;
	let mut by_phone = session(dir.path(), &store, &phone).await;
	sessions::revoke(dir.path(), &store, "alice", "laptop");
	ends(&mut by_laptop, "IMAP app password").await;
	goes_on(&mut by_phone).await;
}

#[tokio::test]
async fn a_change_that_is_not_of_credentials_ends_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = accounts::store(dir.path(), &["alice", "bob"]);
	let mut tls = session(dir.path(), &store, fixtures::password()).await;
	for change in UNRELATED {
		change.apply(&store);
		goes_on(&mut tls).await;
	}
}

#[tokio::test]
async fn the_rewrite_of_the_hash_after_a_sign_in_ends_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = sessions::store_with_weak_hash(dir.path());
	let before = sessions::stored_hash(&store);
	let mut tls = session(dir.path(), &store, fixtures::password()).await;
	sessions::rewritten(&store, &before).await;
	goes_on(&mut tls).await;
}
