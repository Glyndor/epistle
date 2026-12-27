//! Over a real socket: a change of credentials ends a signed-in session.

use super::*;
use crate::directory_store::AccountStore;
use crate::test_support::sessions::{self, CHANGES, TICK, read_until};
use crate::test_support::{accounts, fixtures};

use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

async fn session(
	dir: &std::path::Path,
	store: &AccountStore,
	secret: &str,
) -> TlsStream<TcpStream> {
	let (acceptor, cert) = crate::tls::test_support::acceptor_and_cert();
	let server =
		Server::new(dir.to_path_buf(), store.handle(), acceptor).with_credential_tick(TICK);
	let (client, accepted) = sessions::pair().await;
	let peer = accepted.peer_addr().expect("peer").ip();
	tokio::spawn(async move { server.handle(accepted, peer).await });
	let mut tls = sessions::tls(client, cert).await;
	read_until(&mut tls, "\r\n").await;
	for command in ["USER alice".to_string(), format!("PASS {secret}")] {
		tls.write_all(format!("{command}\r\n").as_bytes())
			.await
			.expect("send");
		let reply = read_until(&mut tls, "\r\n").await;
		assert!(reply.starts_with("+OK"), "{reply}");
	}
	tls
}

async fn goes_on(tls: &mut TlsStream<TcpStream>) {
	tokio::time::sleep(TICK * 4).await;
	tls.write_all(b"NOOP\r\n").await.expect("noop");
	let reply = read_until(tls, "\r\n").await;
	assert!(reply.starts_with("+OK"), "{reply}");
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
		let seen = sessions::until_closed(&mut tls, "POP3").await;
		assert!(
			seen.contains("-ERR account no longer available"),
			"{change:?}: {seen}"
		);
	}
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
	let seen = sessions::until_closed(&mut by_laptop, "POP3").await;
	assert!(seen.contains("-ERR account no longer available"), "{seen}");
	goes_on(&mut by_phone).await;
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
