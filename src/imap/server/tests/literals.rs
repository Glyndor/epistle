//! IMAP server tests for literal-bearing command framing.

use super::*;
use crate::test_support::fixtures;
use std::collections::HashMap;
use std::time::Duration;

use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

fn directory() -> DirectoryHandle {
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

async fn read_until(tls: &mut (impl AsyncRead + Unpin), needle: &str) -> String {
	let mut got = String::new();
	let mut chunk = [0u8; 4096];
	while !got.contains(needle) {
		let n = tls.read(&mut chunk).await.expect("read");
		assert!(n > 0, "closed waiting for {needle:?}: {got}");
		got.push_str(&String::from_utf8_lossy(&chunk[..n]));
	}
	got
}

/// RFC 7888 §4: when the server rejects a non-synchronizing literal it must
/// consume the literal bytes. Otherwise the payload arrives as the next
/// command line and is parsed as a real command.
#[tokio::test]
async fn rejected_non_sync_literal_is_discarded() {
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

	// APPEND to a mailbox that does not exist (TRYCREATE). Use the non-sync
	// {N+} form, so the client sends the bytes regardless. The literal
	// payload is crafted to look like `x LOGOUT\r\n`; if the server fails
	// to discard, that line is parsed as a tagged command.
	let inner = b"x LOGOUT\r\n";
	let header = format!("a2 APPEND Missing {{{}+}}\r\n", inner.len());
	tls.write_all(header.as_bytes())
		.await
		.expect("append header");
	tls.write_all(inner).await.expect("append payload");
	// The CRLF that ends the command line after its literal.
	tls.write_all(b"\r\n").await.expect("command end");

	// The rejected APPEND returns a tagged NO. The literal bytes must not be
	// parsed as a real command, so no `x OK` ever appears.
	let reply = read_until(&mut tls, "a2 NO").await;
	assert!(
		reply.contains("a2 NO"),
		"rejected APPEND must produce a tagged NO: {reply}"
	);
	assert!(
		!reply.contains("x OK"),
		"x LOGOUT must NOT be executed as a tagged command: {reply}"
	);

	// Session continues: a real command works.
	tls.write_all(b"a3 NOOP\r\n").await.expect("noop");
	read_until(&mut tls, "a3 OK").await;

	tls.write_all(b"a4 LOGOUT\r\n").await.expect("logout");
	let _ = read_until(&mut tls, "a4 OK").await;
	task.abort();
}

/// RFC 7888 §4: a successful non-synchronizing literal APPEND must NOT
/// produce a continuation response. The client sends the literal bytes
/// immediately after the command line; if the server replies with
/// `+ ready for literal data` it confuses clients that already sent the
/// bytes, and Dovecot's imaptest (and any IMAP4rev2 client using
/// LITERAL+) crashes here because its APPEND state machine assumes the
/// tagged response comes next.
#[tokio::test]
async fn append_non_sync_literal_sends_no_continuation() {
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

	// Non-synchronizing literal: the client sends the body right after the
	// command line and expects the tagged response, not a `+` continuation.
	let inner = b"Subject: hi\r\n\r\nbody";
	let header = format!("a2 APPEND INBOX {{{}+}}\r\n", inner.len());
	tls.write_all(header.as_bytes())
		.await
		.expect("append header");
	tls.write_all(inner).await.expect("append payload");
	// Trailer CRLF that terminates the literal (RFC 9051 §6.3.2).
	tls.write_all(b"\r\n").await.expect("trailer");

	let reply = read_until(&mut tls, "a2 OK").await;
	assert!(
		reply.starts_with("a2 OK") || reply.contains("\r\na2 OK"),
		"non-sync APPEND must reply with the tagged response only, saw: {reply}"
	);
	assert!(
		!reply.contains("ready for literal"),
		"non-sync APPEND must NOT send a continuation response, saw: {reply}"
	);

	tls.write_all(b"a3 LOGOUT\r\n").await.expect("logout");
	let _ = read_until(&mut tls, "a3 OK").await;
	task.abort();
}

/// APPEND must not store the message before the trailing CRLF has been
/// validated. A literal followed by garbage instead of CRLF must produce
/// BAD and leave the mailbox empty (RFC 9051 §6.3.2: the literal is
/// followed by CRLF, or by another literal for MULTIAPPEND).
#[tokio::test(start_paused = true)]
async fn append_literal_with_bad_trailer_does_not_store() {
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

	// Send a 6-byte literal followed by a CRLF line ("BB\r\n"): the trailer
	// is the two non-CRLF bytes "BB", then the line decoder sees an empty
	// line. The server must reject the APPEND with BAD without storing.
	// We then send a STATUS query and expect MESSAGES 0.
	tls.write_all(b"a2 APPEND INBOX {6}\r\n")
		.await
		.expect("append header");
	read_until(&mut tls, "+").await;
	tls.write_all(b"AAAAAABB\r\n")
		.await
		.expect("literal+garbage+crlf");

	// Read whatever the server sends next for up to 5 seconds. The tagged
	// response for `a2` must be BAD, never OK.
	let mut chunk = [0u8; 4096];
	let mut seen = String::new();
	let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
	while !seen.contains("a2 ") && tokio::time::Instant::now() < deadline {
		match tokio::time::timeout(Duration::from_millis(200), tls.read(&mut chunk)).await {
			Ok(Ok(0)) => break,
			Ok(Ok(n)) => seen.push_str(&String::from_utf8_lossy(&chunk[..n])),
			Ok(Err(_)) => break,
			Err(_) => break,
		}
	}
	assert!(
		seen.contains("a2 BAD"),
		"APPEND with non-CRLF trailer must be BAD, saw: {seen}"
	);
	assert!(
		!seen.contains("a2 OK"),
		"rejected APPEND must NOT be OK, saw: {seen}"
	);

	// The mailbox must remain empty: STATUS returns MESSAGES 0.
	tls.write_all(b"a3 STATUS INBOX (MESSAGES)\r\n")
		.await
		.expect("status");
	let status = read_until(&mut tls, "a3 OK").await;
	assert!(
		status.contains("MESSAGES 0"),
		"the rejected APPEND must not store a message: {status}"
	);

	tls.write_all(b"a4 LOGOUT\r\n").await.expect("logout");
	let _ = read_until(&mut tls, "a4 OK").await;
	task.abort();
}

/// APPEND with a literal that the client never finishes sending must
/// drop the connection when the read deadline passes (RFC 9051 §5.4
/// spirit: a single read may not stall forever).
#[tokio::test(start_paused = true)]
async fn append_literal_read_timeout_drops_connection() {
	let dir = tempfile::tempdir().expect("tempdir");
	std::fs::create_dir_all(dir.path().join("accounts/alice")).expect("dirs");
	let (acceptor, cert) = crate::tls::test_support::acceptor_and_cert();
	let server = Server::new(
		"mail.example.org",
		dir.path().to_path_buf(),
		directory(),
		acceptor,
		TlsMode::Implicit,
	)
	.with_read_timeout(Duration::from_secs(2));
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

	// Announce a literal of 1024 bytes but only send a few, then stall.
	// The server should close the connection after the configured deadline.
	tls.write_all(b"a2 APPEND INBOX {1024}\r\n")
		.await
		.expect("append header");
	let _ = read_until(&mut tls, "+").await;
	tls.write_all(b"only-a-few-by")
		.await
		.expect("partial literal");

	// The literal read is bounded by 2s. Tokio's paused clock advances
	// when nothing else is pending, so the timeout fires deterministically.
	let mut seen = String::new();
	loop {
		let mut chunk = [0u8; 4096];
		match tokio::time::timeout(Duration::from_secs(5), tls.read(&mut chunk)).await {
			Ok(Ok(0)) => break,
			Ok(Ok(n)) => seen.push_str(&String::from_utf8_lossy(&chunk[..n])),
			Ok(Err(_)) => break,
			Err(_) => panic!("server did not close within 5s; partial reply: {seen}"),
		}
	}
	assert!(
		seen.contains("BYE") && seen.contains("timeout"),
		"expected a BYE timeout response, saw: {seen}"
	);
	let _ = task.await;
}

/// Log alice in over implicit TLS and return the client stream.
async fn logged_in() -> (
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
	(tls, task, dir)
}

/// The CRLF that ends a rejected APPEND after its literal belongs to that
/// command. Answering it as an empty command sent `* BAD` (imaptest's
/// `append` script reports it on its APPEND to a missing mailbox).
#[tokio::test]
async fn the_line_end_after_a_rejected_literal_is_not_a_command() {
	let (mut tls, task, _dir) = logged_in().await;
	tls.write_all(b"a2 APPEND Missing {2+}\r\nhi\r\na3 NOOP\r\n")
		.await
		.expect("append");
	let reply = read_until(&mut tls, "a3 OK").await;
	assert!(reply.contains("a2 NO"), "{reply}");
	assert!(!reply.contains("BAD"), "{reply}");
	task.abort();
}

/// RFC 3502 MULTIAPPEND: after the first literal, the same command line goes
/// on with the next message and its literal. When the command is rejected,
/// every literal of it is drained, and none of their bytes or the flags
/// between them reach the parser as commands.
#[tokio::test]
async fn every_literal_of_a_rejected_multiappend_is_drained() {
	let (mut tls, task, _dir) = logged_in().await;
	tls.write_all(
		b"a2 APPEND Missing {10+}\r\nx LOGOUT\r\n (\\Seen) {10+}\r\ny LOGOUT\r\n\r\na3 NOOP\r\n",
	)
	.await
	.expect("multiappend");
	let reply = read_until(&mut tls, "a3 OK").await;
	assert!(reply.contains("a2 NO"), "{reply}");
	assert!(!reply.contains("BAD"), "{reply}");
	assert!(
		!reply.contains("x OK") && !reply.contains("y OK"),
		"{reply}"
	);
	task.abort();
}

/// A line without a tag that announces a non-synchronizing literal is refused,
/// and its payload is drained with it: the CREATE the payload spells is not run.
#[tokio::test]
async fn a_tagless_line_drains_its_non_synchronizing_literal() {
	let (mut tls, task, _dir) = logged_in().await;
	tls.write_all(b"x{19+}\r\nz CREATE Injected\r\n\r\na3 NOOP\r\n")
		.await
		.expect("commands");
	let reply = read_until(&mut tls, "a3 OK").await;
	assert!(!reply.lines().any(|line| line.starts_with("z ")), "{reply}");
	task.abort();
}

/// A line that is not UTF-8 ends the command waiting for the rest of its line,
/// so the next command is answered under its own tag.
#[tokio::test]
async fn a_non_utf8_line_ends_the_command_waiting_for_its_rest() {
	let (mut tls, task, _dir) = logged_in().await;
	tls.write_all(b"a2 SEARCH SUBJECT {5}\r\nhello \xff\r\na4 NOOP\r\na5 LOGOUT\r\n")
		.await
		.expect("commands");
	let reply = read_until(&mut tls, "a5 OK").await;
	assert!(
		reply.contains("a2 BAD [CLIENTBUG] non-ASCII command\r\n"),
		"{reply}"
	);
	assert!(reply.contains("a4 OK NOOP completed\r\n"), "{reply}");
	task.abort();
}
