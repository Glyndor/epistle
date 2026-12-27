//! Over a real socket: a change of credentials ends a signed-in submission
//! session, and any other change leaves it open.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

use super::*;
use crate::directory_store::AccountStore;
use crate::smtp::sink::MemorySink;
use crate::test_support::sessions::{self, CHANGES, TICK, UNRELATED, read_until};
use crate::test_support::{accounts, fixtures};

const WITHDRAWN: &str = "421 4.7.0 account no longer available";

/// A submission session of `alice` on a real socket, signed in with `secret`.
async fn session(store: &AccountStore, secret: &str) -> TlsStream<TcpStream> {
	let (acceptor, cert) = crate::tls::test_support::acceptor_and_cert();
	let sink = Arc::new(MemorySink::new()) as Arc<dyn MessageSink>;
	let server = Server::new("mail.example.org", sink)
		.with_directory(store.handle())
		.with_tls(
			crate::tls::ReloadableAcceptor::new(acceptor),
			TlsMode::Opportunistic,
		)
		.with_credential_tick(TICK);
	let (mut client, accepted) = sessions::pair().await;
	tokio::spawn(async move { server.handle(accepted, None).await });
	read_until(&mut client, "\r\n").await;
	client
		.write_all(b"EHLO c.example.org\r\n")
		.await
		.expect("ehlo");
	read_until(&mut client, "250 ").await;
	client.write_all(b"STARTTLS\r\n").await.expect("starttls");
	read_until(&mut client, "220 ").await;
	let mut tls = sessions::tls(client, cert).await;
	tls.write_all(b"EHLO c.example.org\r\n")
		.await
		.expect("ehlo");
	read_until(&mut tls, "250 ").await;
	let plain = B64.encode(format!("\0alice\0{secret}"));
	tls.write_all(format!("AUTH PLAIN {plain}\r\n").as_bytes())
		.await
		.expect("auth");
	let reply = read_until(&mut tls, "\r\n").await;
	assert!(reply.starts_with("235 "), "{reply}");
	tls
}

/// The session still answers several ticks after a change.
async fn goes_on(tls: &mut TlsStream<TcpStream>) {
	tokio::time::sleep(TICK * 4).await;
	tls.write_all(b"NOOP\r\n").await.expect("noop");
	let reply = read_until(tls, "\r\n").await;
	assert!(reply.starts_with("250 "), "{reply}");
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
		let mut tls = session(&store, &secret).await;
		goes_on(&mut tls).await;
		change.apply(&store);
		ends(&mut tls, &format!("submission {change:?}")).await;
	}
}

#[tokio::test]
async fn a_revoked_app_password_ends_its_session_and_no_other() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = accounts::store(dir.path(), &["alice"]);
	let laptop = sessions::app_password(&store, "alice", "laptop");
	let phone = sessions::app_password(&store, "alice", "phone");
	let mut by_laptop = session(&store, &laptop).await;
	let mut by_phone = session(&store, &phone).await;
	sessions::revoke(dir.path(), &store, "alice", "laptop");
	ends(&mut by_laptop, "submission app password").await;
	goes_on(&mut by_phone).await;
}

#[tokio::test]
async fn a_change_that_is_not_of_credentials_ends_nothing() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = accounts::store(dir.path(), &["alice", "bob"]);
	let mut tls = session(&store, fixtures::password()).await;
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
	let mut tls = session(&store, fixtures::password()).await;
	sessions::rewritten(&store, &before).await;
	goes_on(&mut tls).await;
}
