//! IMAP server connection-loop tests.

use super::*;
use crate::test_support::fixtures;
use std::collections::HashMap;

use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

pub(in super::super) fn directory() -> DirectoryHandle {
	DirectoryHandle::new(
		crate::smtp::directory::Directory::new(
			["example.org".to_string()],
			[("alice@example.org".to_string(), "alice".to_string())],
		)
		.with_password_hashes(HashMap::from([(
			"alice".to_string(),
			crate::smtp::auth::tests::base::hash(fixtures::password()),
		)])),
	)
}

/// Read from `tls` until `needle` appears in the accumulated output.
pub(in super::super) async fn read_until(
	tls: &mut (impl AsyncRead + Unpin),
	needle: &str,
) -> String {
	let mut got = String::new();
	let mut chunk = [0u8; 4096];
	while !got.contains(needle) {
		let n = tls.read(&mut chunk).await.expect("read");
		assert!(n > 0, "closed waiting for {needle:?}: {got}");
		got.push_str(&String::from_utf8_lossy(&chunk[..n]));
	}
	got
}

#[test]
fn detects_bad_responses() {
	assert!(is_bad_response(b"a1 BAD [CLIENTBUG] invalid arguments\r\n"));
	assert!(is_bad_response(b"* BAD [CLIENTBUG] malformed command\r\n"));
	// Successful and NO responses are not abuse signals.
	assert!(!is_bad_response(b"a1 OK LOGIN completed\r\n"));
	assert!(!is_bad_response(
		b"a1 NO [AUTHENTICATIONFAILED] LOGIN failed\r\n"
	));
	// Only the status line counts: a payload that holds ` BAD ` does not.
	assert!(!is_bad_response(
		b"* 1 FETCH (BODY[] {9}\r\nx BAD y\r\n)\r\na1 OK FETCH completed\r\n"
	));
	// An answer without its final CRLF is judged by its last line.
	assert!(is_bad_response(b"a1 OK done\r\n* BAD [CLIENTBUG] late"));
	assert!(is_bad_response(b"a1 BAD x\r\n"));
	assert!(is_bad_response(b"* BAD x\r\n"));
	assert!(is_bad_response(b"a1 BAD x"));
	assert!(!is_bad_response(
		b"* 1 FETCH (BODY[] {9}\r\nx BAD y\r\n)\r\na1 OK done\r\n"
	));
	assert!(!is_bad_response(b""));
	assert!(!is_bad_response(b"\r\n"));
}

/// An implicit-TLS session logged in as alice with INBOX selected and
/// `message` appended to it, plus the server task that serves it.
async fn session_with_message(
	message: &[u8],
) -> (
	tokio_rustls::client::TlsStream<tokio::io::DuplexStream>,
	tokio::task::JoinHandle<std::io::Result<()>>,
	tempfile::TempDir,
) {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::create_dir_all(dir.path().join("accounts/alice")).expect("dirs");
	let (acceptor, cert) = crate::tls::test_support::acceptor_and_cert();
	let server = Server::new(
		"mail.example.org",
		dir.path().to_path_buf(),
		directory(),
		acceptor,
		TlsMode::Implicit,
	);
	let (client, server_stream) = tokio::io::duplex(64 * 1024);
	let task = tokio::spawn(async move { server.handle(server_stream, None).await });
	let mut roots = RootCertStore::empty();
	roots.add(cert).expect("trust cert");
	crate::tls::ensure_crypto_provider();
	let config = ClientConfig::builder()
		.with_root_certificates(roots)
		.with_no_client_auth();
	let connector = TlsConnector::from(Arc::new(config));
	let name = ServerName::try_from("mail.example.org").expect("name");
	let mut tls = connector.connect(name, client).await.expect("handshake");
	read_until(&mut tls, "IMAP4rev2 ready").await;
	tls.write_all(format!("a1 LOGIN alice {}\r\n", fixtures::password()).as_bytes())
		.await
		.expect("login");
	read_until(&mut tls, "a1 OK").await;
	tls.write_all(format!("a2 APPEND INBOX {{{}}}\r\n", message.len()).as_bytes())
		.await
		.expect("append cmd");
	read_until(&mut tls, "+").await;
	tls.write_all(message).await.expect("literal");
	tls.write_all(b"\r\n").await.expect("crlf");
	read_until(&mut tls, "a2 OK").await;
	tls.write_all(b"a3 SELECT INBOX\r\n").await.expect("select");
	read_until(&mut tls, "a3 OK").await;
	(tls, task, dir)
}

/// Each answer ends with its own tagged completion, and the connection is
/// still open after the last one.
async fn fetch_answers_stay_whole(
	tls: &mut tokio_rustls::client::TlsStream<tokio::io::DuplexStream>,
	command: &str,
) {
	for n in 0..25 {
		let tag = format!("f{n}");
		tls.write_all(format!("{tag} {command}\r\n").as_bytes())
			.await
			.expect("fetch");
		let answer = read_until(tls, &format!("{tag} OK")).await;
		assert!(answer.contains(&format!("\r\n{tag} OK")), "{answer}");
	}
	tls.write_all(b"noop NOOP\r\n").await.expect("noop");
	read_until(tls, "noop OK").await;
}

#[tokio::test]
async fn a_fetch_whose_body_holds_bad_does_not_count_as_an_error() {
	let (mut tls, task, _dir) =
		session_with_message(b"From: c@x.example\r\nSubject: plain\r\n\r\nx BAD y\r\n").await;
	fetch_answers_stay_whole(&mut tls, "FETCH 1 BODY[]").await;
	tls.write_all(b"a9 LOGOUT\r\n").await.expect("logout");
	read_until(&mut tls, "a9 OK").await;
	task.abort();
}

#[tokio::test]
async fn a_fetch_whose_subject_holds_bad_does_not_count_as_an_error() {
	let (mut tls, task, _dir) =
		session_with_message(b"From: c@x.example\r\nSubject: x BAD y\r\n\r\nbody\r\n").await;
	fetch_answers_stay_whole(&mut tls, "FETCH 1 ENVELOPE").await;
	tls.write_all(b"a9 LOGOUT\r\n").await.expect("logout");
	read_until(&mut tls, "a9 OK").await;
	task.abort();
}

#[tokio::test]
async fn starttls_upgrade_then_login() {
	let dir = tempfile::tempdir().expect("tempdir");
	let (acceptor, cert) = crate::tls::test_support::acceptor_and_cert();
	let server = Server::new(
		"mail.example.org",
		dir.path().to_path_buf(),
		directory(),
		acceptor,
		TlsMode::StartTls,
	);

	let (mut client, server_stream) = tokio::io::duplex(64 * 1024);
	let task = tokio::spawn(async move { server.handle(server_stream, None).await });

	// Plaintext greeting advertises STARTTLS.
	let mut chunk = [0u8; 1024];
	let read = client.read(&mut chunk).await.expect("greeting");
	let greeting = String::from_utf8_lossy(&chunk[..read]).to_string();
	assert!(greeting.contains("STARTTLS"), "{greeting}");

	client
		.write_all(b"a1 STARTTLS\r\n")
		.await
		.expect("starttls");
	let read = client.read(&mut chunk).await.expect("ok");
	assert!(String::from_utf8_lossy(&chunk[..read]).contains("a1 OK"));

	// Handshake over the same stream.
	let mut roots = RootCertStore::empty();
	roots.add(cert).expect("trust cert");
	crate::tls::ensure_crypto_provider();
	let config = ClientConfig::builder()
		.with_root_certificates(roots)
		.with_no_client_auth();
	let connector = TlsConnector::from(Arc::new(config));
	let name = ServerName::try_from("mail.example.org").expect("name");
	let mut tls = connector.connect(name, client).await.expect("handshake");

	tls.write_all(format!("a2 LOGIN alice {}\r\n", fixtures::password()).as_bytes())
		.await
		.expect("login");
	let read = tls.read(&mut chunk).await.expect("response");
	let response = String::from_utf8_lossy(&chunk[..read]).to_string();
	assert!(response.contains("a2 OK"), "{response}");
	tls.write_all(b"a3 LOGOUT\r\n").await.expect("logout");
	let _ = tls.read(&mut chunk).await;
	task.abort();
}

#[tokio::test]
async fn full_read_session_over_tls() {
	let dir = tempfile::tempdir().expect("tempdir");
	let inbox = dir.path().join("accounts/alice/new");
	std::fs::create_dir_all(&inbox).expect("dirs");
	let id = uuid::Uuid::now_v7();
	std::fs::write(
		inbox.join(format!("{id}.eml")),
		b"From: b@x.example\r\nSubject: hi\r\n\r\nhello\r\n",
	)
	.expect("write");

	let (acceptor, cert) = crate::tls::test_support::acceptor_and_cert();
	let server = Server::new(
		"mail.example.org",
		dir.path().to_path_buf(),
		directory(),
		acceptor,
		TlsMode::Implicit,
	);

	let (client, server_stream) = tokio::io::duplex(64 * 1024);
	let task = tokio::spawn(async move { server.handle(server_stream, None).await });

	let mut roots = RootCertStore::empty();
	roots.add(cert).expect("trust cert");
	crate::tls::ensure_crypto_provider();
	let config = ClientConfig::builder()
		.with_root_certificates(roots)
		.with_no_client_auth();
	let connector = TlsConnector::from(Arc::new(config));
	let name = ServerName::try_from("mail.example.org").expect("name");
	let mut tls = connector.connect(name, client).await.expect("handshake");

	let greeting = read_until(&mut tls, "IMAP4rev2 ready").await;
	assert!(greeting.starts_with("* OK"), "{greeting}");

	tls.write_all(format!("a1 LOGIN alice {}\r\n", fixtures::password()).as_bytes())
		.await
		.expect("login");
	read_until(&mut tls, "a1 OK").await;

	tls.write_all(b"a2 SELECT INBOX\r\n").await.expect("select");
	let select = read_until(&mut tls, "a2 OK").await;
	assert!(select.contains("* 1 EXISTS"), "{select}");

	tls.write_all(b"a3 FETCH 1 (BODY[])\r\n")
		.await
		.expect("fetch");
	let fetch = read_until(&mut tls, "a3 OK").await;
	assert!(fetch.contains("Subject: hi"), "{fetch}");

	tls.write_all(b"a4 LOGOUT\r\n").await.expect("logout");
	read_until(&mut tls, "a4 OK").await;
	task.abort();
}

/// A StartTLS-mode server (greets in plaintext) plus a connected client.
pub(in super::super) fn plaintext_server() -> (
	tokio::io::DuplexStream,
	tokio::task::JoinHandle<std::io::Result<()>>,
) {
	let dir = tempfile::tempdir().expect("tempdir");
	let (acceptor, _cert) = crate::tls::test_support::acceptor_and_cert();
	let server = Server::new(
		"mail.example.org",
		dir.path().to_path_buf(),
		directory(),
		acceptor,
		TlsMode::StartTls,
	);
	let (client, server_stream) = tokio::io::duplex(256 * 1024);
	let task = tokio::spawn(async move { server.handle(server_stream, None).await });
	(client, task)
}

async fn read_chunk(client: &mut tokio::io::DuplexStream) -> String {
	let mut chunk = [0u8; 4096];
	let read = client.read(&mut chunk).await.expect("read");
	String::from_utf8_lossy(&chunk[..read]).to_string()
}

#[tokio::test]
async fn non_ascii_command_is_bad() {
	let (mut client, task) = plaintext_server();
	assert!(read_chunk(&mut client).await.starts_with("* OK"));
	client.write_all(&[0xff, 0xfe]).await.expect("write");
	client.write_all(b"\r\n").await.expect("write");
	assert!(
		read_chunk(&mut client)
			.await
			.contains("BAD [CLIENTBUG] non-ASCII")
	);
	drop(client);
	let _ = task.await;
}

#[tokio::test]
async fn overlong_line_closes_with_bye() {
	let (mut client, task) = plaintext_server();
	let _ = read_chunk(&mut client).await;
	let huge = vec![b'A'; 200 * 1024];
	client.write_all(&huge).await.expect("write");
	client.write_all(b"\r\n").await.expect("write");
	assert!(read_chunk(&mut client).await.contains("BYE line too long"));
	let _ = task.await;
}

#[tokio::test]
async fn repeated_bad_commands_close_with_bye() {
	let (mut client, task) = plaintext_server();
	let _ = read_chunk(&mut client).await;
	let mut seen = String::new();
	for _ in 0..30 {
		let _ = client.write_all(b"a BOGUSCMD\r\n").await;
	}
	loop {
		let mut chunk = [0u8; 4096];
		let read = client.read(&mut chunk).await.expect("read");
		if read == 0 {
			break;
		}
		seen.push_str(&String::from_utf8_lossy(&chunk[..read]));
	}
	assert!(seen.contains("BYE too many errors"), "{seen}");
	let _ = task.await;
}

#[tokio::test]
async fn twenty_tagged_errors_close_with_bye() {
	let (mut client, task) = plaintext_server();
	let _ = read_chunk(&mut client).await;
	for n in 0..MAX_ERROR_STREAK {
		client
			.write_all(format!("e{n} BOGUSCMD\r\n").as_bytes())
			.await
			.expect("write");
	}
	let mut seen = String::new();
	loop {
		let mut chunk = [0u8; 4096];
		let read = client.read(&mut chunk).await.expect("read");
		if read == 0 {
			break;
		}
		seen.push_str(&String::from_utf8_lossy(&chunk[..read]));
	}
	assert!(seen.contains("* BYE too many errors"), "{seen}");
	let _ = task.await;
}

#[tokio::test]
async fn a_good_command_resets_the_error_count() {
	let (mut client, task) = plaintext_server();
	let _ = read_chunk(&mut client).await;
	for round in ["a", "b"] {
		for n in 0..MAX_ERROR_STREAK - 1 {
			client
				.write_all(format!("{round}{n} BOGUSCMD\r\n").as_bytes())
				.await
				.expect("write");
			read_until(&mut client, &format!("{round}{n} BAD")).await;
		}
		client
			.write_all(format!("{round}ok NOOP\r\n").as_bytes())
			.await
			.expect("write");
		read_until(&mut client, &format!("{round}ok OK")).await;
	}
	client.write_all(b"last NOOP\r\n").await.expect("write");
	let answer = read_until(&mut client, "last OK").await;
	assert!(!answer.contains("BYE"), "{answer}");
	drop(client);
	let _ = task.await;
}

#[tokio::test]
async fn eof_ends_the_connection() {
	let (mut client, task) = plaintext_server();
	let _ = read_chunk(&mut client).await;
	drop(client);
	assert!(task.await.expect("join").is_ok());
}

mod line_limit;

mod append_auth;
mod idle;
