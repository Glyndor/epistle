//! Over a real socket: a change of credentials ends a signed-in session.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;

use super::*;
use crate::directory_store::AccountStore;
use crate::test_support::sessions::{self, CHANGES, Change, TICK, read_until};
use crate::test_support::{accounts, fixtures};

use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

async fn session(
	dir: &std::path::Path,
	store: &AccountStore,
	secret: &str,
) -> TlsStream<TcpStream> {
	std::fs::create_dir_all(dir.join("accounts/alice")).expect("dirs");
	let (acceptor, cert) = crate::tls::test_support::acceptor_and_cert();
	let server =
		Server::new(dir.to_path_buf(), store.handle(), acceptor).with_credential_tick(TICK);
	let (mut client, accepted) = sessions::pair().await;
	tokio::spawn(async move { server.handle_stream(accepted).await });
	read_until(&mut client, "OK").await;
	client.write_all(b"STARTTLS\r\n").await.expect("starttls");
	read_until(&mut client, "\r\n").await;
	let mut tls = sessions::tls(client, cert).await;
	read_until(&mut tls, "\r\nOK").await;
	let plain = B64.encode(format!("\0alice\0{secret}"));
	tls.write_all(format!("AUTHENTICATE \"PLAIN\" \"{plain}\"\r\n").as_bytes())
		.await
		.expect("authenticate");
	let reply = read_until(&mut tls, "\r\n").await;
	assert!(reply.starts_with("OK"), "{reply}");
	tls
}

async fn goes_on(tls: &mut TlsStream<TcpStream>) {
	tokio::time::sleep(TICK * 4).await;
	tls.write_all(b"NOOP\r\n").await.expect("noop");
	let reply = read_until(tls, "\r\n").await;
	assert!(reply.starts_with("OK"), "{reply}");
}

#[tokio::test]
async fn every_change_of_credentials_ends_a_session() {
	for change in CHANGES {
		let dir = tempfile::tempdir().expect("tempdir");
		let store = accounts::store(dir.path(), &["alice"]);
		change.prepare(&store);
		let secret = change.secret(&store);
		let mut tls = session(dir.path(), &store, &secret).await;
		change.apply(&store);
		let seen = sessions::until_closed(&mut tls, "ManageSieve").await;
		assert!(
			seen.contains("BYE \"account no longer available\""),
			"{change:?}: {seen}"
		);
	}
}

#[tokio::test]
async fn a_change_of_another_account_ends_no_session() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = accounts::store(dir.path(), &["alice", "bob"]);
	let mut tls = session(dir.path(), &store, fixtures::password()).await;
	sessions::new_password(&store, "bob");
	goes_on(&mut tls).await;
}

#[tokio::test]
async fn a_rehash_of_the_same_password_ends_no_session() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = sessions::store_with_weak_hash(dir.path());
	let before = sessions::stored_hash(&store);
	let mut tls = session(dir.path(), &store, fixtures::password()).await;
	sessions::rewritten(&store, &before).await;
	goes_on(&mut tls).await;
}

#[tokio::test]
async fn a_session_with_the_account_unchanged_goes_on() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = accounts::store(dir.path(), &["alice"]);
	let mut tls = session(dir.path(), &store, fixtures::password()).await;
	goes_on(&mut tls).await;
	goes_on(&mut tls).await;
	goes_on(&mut tls).await;
}

#[tokio::test]
async fn a_connection_not_signed_in_ends_with_the_pre_authentication_timeout() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = accounts::store(dir.path(), &["alice"]);
	std::fs::create_dir_all(dir.path().join("accounts/alice")).expect("dirs");
	let (acceptor, _cert) = crate::tls::test_support::acceptor_and_cert();
	let server = Server::new(dir.path().to_path_buf(), store.handle(), acceptor)
		.with_credential_tick(TICK)
		.with_preauth_timeout(TICK * 10);
	let (mut client, accepted) = sessions::pair().await;
	tokio::spawn(async move { server.handle_stream(accepted).await });
	read_until(&mut client, "OK").await;
	Change::Password.apply(&store);
	let seen = sessions::until_closed(&mut client, "ManageSieve").await;
	assert!(
		seen.contains("BYE \"Pre-authentication timeout.\""),
		"{seen}"
	);
	assert!(!seen.contains("account no longer available"), "{seen}");
}
