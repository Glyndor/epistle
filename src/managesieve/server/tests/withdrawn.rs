//! A signed-in session whose account was disabled, or had its credentials
//! reset, gets `BYE` and a close at its next command. Another account's
//! change leaves it alone.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

use super::*;
use crate::directory_store::AccountStore;
use crate::test_support::{accounts, fixtures};
use tokio::io::DuplexStream;

const WITHDRAWN: &str = "BYE \"account no longer available\"\r\n";

/// The command loop over the store's directory handle, signed in as alice.
async fn signed_in(
	dir: &std::path::Path,
	store: &AccountStore,
) -> (DuplexStream, tokio::task::JoinHandle<std::io::Result<()>>) {
	std::fs::create_dir_all(dir.join("accounts/alice")).expect("dirs");
	let (acceptor, _cert) = crate::tls::test_support::acceptor_and_cert();
	let server = Server::new(dir.to_path_buf(), store.handle(), acceptor);
	let (mut client, server_stream) = tokio::io::duplex(64 * 1024);
	let task =
		tokio::spawn(async move { server.handle_preauth_for_test(server_stream, "alice").await });
	let mut greeting = String::new();
	while !greeting.ends_with("OK\r\n") && !greeting.contains("\r\nOK ") {
		greeting.push_str(&read_chunk(&mut client).await);
	}
	(client, task)
}

async fn read_chunk(client: &mut DuplexStream) -> String {
	let mut chunk = [0u8; 4096];
	let read = client.read(&mut chunk).await.expect("read");
	String::from_utf8_lossy(&chunk[..read]).to_string()
}

/// The reply to `command`, then whether the server closed after it.
async fn answer(client: &mut DuplexStream, command: &str) -> (String, bool) {
	client
		.write_all(format!("{command}\r\n").as_bytes())
		.await
		.expect("command");
	let first = read_chunk(client).await;
	let mut chunk = [0u8; 16];
	let closed = first == WITHDRAWN && client.read(&mut chunk).await.expect("read") == 0;
	(first, closed)
}

#[tokio::test]
async fn a_command_after_the_account_is_disabled_gets_bye() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = accounts::store(dir.path(), &["alice", "bob"]);
	let (mut client, task) = signed_in(dir.path(), &store).await;
	accounts::disable(&store, "alice");
	assert_eq!(
		answer(&mut client, "LISTSCRIPTS").await,
		(WITHDRAWN.to_string(), true)
	);
	assert!(task.await.expect("join").is_ok());
}

#[tokio::test]
async fn a_command_after_a_credential_reset_gets_bye() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = accounts::store(dir.path(), &["alice", "bob"]);
	let (mut client, task) = signed_in(dir.path(), &store).await;
	accounts::reset(&store, "alice");
	assert_eq!(
		answer(&mut client, "LISTSCRIPTS").await,
		(WITHDRAWN.to_string(), true)
	);
	assert!(task.await.expect("join").is_ok());
}

#[tokio::test]
async fn disabling_another_account_leaves_the_session_alone() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = accounts::store(dir.path(), &["alice", "bob"]);
	let (mut client, task) = signed_in(dir.path(), &store).await;
	accounts::disable(&store, "bob");
	let (listed, closed) = answer(&mut client, "LISTSCRIPTS").await;
	assert!(listed.starts_with("OK"), "{listed}");
	assert!(!closed);
	task.abort();
}

#[tokio::test]
async fn a_command_after_the_account_is_removed_closes_the_session() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = accounts::store(dir.path(), &["alice", "bob"]);
	let (mut client, task) = signed_in(dir.path(), &store).await;
	store.remove("alice").expect("remove");
	assert_eq!(
		answer(&mut client, "LISTSCRIPTS").await,
		(WITHDRAWN.to_string(), true)
	);
	assert!(task.await.expect("join").is_ok());
}

#[tokio::test]
async fn a_new_account_under_the_same_name_does_not_continue_the_session() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = accounts::store(dir.path(), &["alice", "bob"]);
	let (mut client, task) = signed_in(dir.path(), &store).await;
	accounts::replace(dir.path(), &store, "alice");
	assert_eq!(
		answer(&mut client, "LISTSCRIPTS").await,
		(WITHDRAWN.to_string(), true)
	);
	assert!(task.await.expect("join").is_ok());
}

#[tokio::test]
async fn a_replaced_account_cannot_store_a_script() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = accounts::store(dir.path(), &["alice", "bob"]);
	let (mut client, task) = signed_in(dir.path(), &store).await;
	accounts::replace(dir.path(), &store, "alice");
	let script = b"require \"fileinto\";";
	let header = format!("PUTSCRIPT \"new\" {{{}+}}\r\n", script.len());
	client.write_all(header.as_bytes()).await.expect("header");
	client.write_all(script).await.expect("literal");
	assert_eq!(reply(&mut client).await, WITHDRAWN);
	let mut chunk = [0u8; 16];
	assert_eq!(client.read(&mut chunk).await.expect("read"), 0);
	assert!(task.await.expect("join").is_ok());
	assert!(
		!dir.path().join("accounts/alice/sieve/new.sieve").exists(),
		"the script was stored under the replacement account"
	);
}

#[tokio::test]
async fn a_new_unrelated_account_leaves_the_session_alone() {
	let dir = tempfile::tempdir().expect("tempdir");
	let store = accounts::store(dir.path(), &["alice", "bob"]);
	let (mut client, task) = signed_in(dir.path(), &store).await;
	accounts::add(&store, "carol");
	let (listed, closed) = answer(&mut client, "LISTSCRIPTS").await;
	assert!(listed.starts_with("OK"), "{listed}");
	assert!(!closed);
	task.abort();
}

/// Read until a line starting with `OK`, `NO` or `BYE` ends the response.
async fn reply(stream: &mut (impl AsyncRead + Unpin)) -> String {
	let mut got = String::new();
	let mut chunk = [0u8; 4096];
	loop {
		let n = stream.read(&mut chunk).await.expect("read");
		assert!(n > 0, "closed after {got:?}");
		got.push_str(&String::from_utf8_lossy(&chunk[..n]));
		let done = got.ends_with("\r\n")
			&& got
				.trim_end_matches("\r\n")
				.rsplit("\r\n")
				.next()
				.is_some_and(|line| ["OK", "NO", "BYE"].iter().any(|k| line.starts_with(k)));
		if done {
			return got;
		}
	}
}

#[tokio::test]
async fn an_account_replaced_after_a_sign_in_over_tls_gets_bye() {
	// The identifier is taken at the AUTHENTICATE sign-in itself, not from a
	// test-only adoption, so the replacement is seen by a session that
	// really signed in.
	let dir = tempfile::tempdir().expect("tempdir");
	let store = accounts::store(dir.path(), &["alice", "bob"]);
	let (acceptor, cert) = crate::tls::test_support::acceptor_and_cert();
	let server = Server::new(dir.path().to_path_buf(), store.handle(), acceptor);
	let (mut client, server_stream) = tokio::io::duplex(64 * 1024);
	let task = tokio::spawn(async move { server.handle_stream(server_stream).await });
	assert!(reply(&mut client).await.contains("\"STARTTLS\""));
	client.write_all(b"STARTTLS\r\n").await.expect("starttls");
	assert_eq!(
		reply(&mut client).await,
		"OK \"Begin TLS negotiation now.\"\r\n"
	);

	let mut roots = RootCertStore::empty();
	roots.add(cert).expect("trust cert");
	crate::tls::ensure_crypto_provider();
	let config = ClientConfig::builder()
		.with_root_certificates(roots)
		.with_no_client_auth();
	let name = ServerName::try_from("mail.example.org").expect("name");
	let mut tls = TlsConnector::from(Arc::new(config))
		.connect(name, client)
		.await
		.expect("handshake");
	assert!(reply(&mut tls).await.contains("\"SASL\" \"PLAIN\""));

	let plain = B64.encode(format!("\0alice\0{}", fixtures::password()));
	tls.write_all(format!("AUTHENTICATE \"PLAIN\" \"{plain}\"\r\n").as_bytes())
		.await
		.expect("authenticate");
	assert!(reply(&mut tls).await.starts_with("OK"), "sign-in refused");

	accounts::replace(dir.path(), &store, "alice");
	tls.write_all(b"LISTSCRIPTS\r\n")
		.await
		.expect("listscripts");
	assert_eq!(reply(&mut tls).await, WITHDRAWN);
	let mut chunk = [0u8; 16];
	let closed = matches!(
		tokio::time::timeout(std::time::Duration::from_secs(5), tls.read(&mut chunk)).await,
		Ok(Ok(0)) | Ok(Err(_))
	);
	assert!(closed, "the connection stays open after BYE");
	assert!(task.await.expect("join").is_ok());
}
