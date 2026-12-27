//! A listener at its connection cap answers with a refusal line where its
//! greeting goes. The listener is up and answering, so the probe counts that
//! answer as alive; a line that is some other failure still fails it.

use std::sync::Arc;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

use super::{probe_all, render};
use crate::cli::probe::protocols::{
	Greeting, check_imap_greeting, check_pop3_greeting, check_sieve_greeting, check_smtp_banner,
};
use crate::config::Listener;
use crate::directory_store::DirectoryHandle;
use crate::net::conn_limit::test_support::connect;

#[tokio::test]
async fn a_smtp_listener_at_its_cap_is_alive() {
	let mut line: &[u8] = b"421 4.7.0 too many connections, try again later\r\n";
	assert!(check_smtp_banner(&mut line).await.is_ok());
}

#[tokio::test]
async fn a_smtp_listener_at_its_cap_answers_at_its_connection_limit() {
	let mut line: &[u8] = b"421 4.7.0 too many connections, try again later\r\n";
	assert_eq!(check_smtp_banner(&mut line).await, Ok(Greeting::AtLimit));
}

#[tokio::test]
async fn a_smtp_greeting_is_ready() {
	let mut line: &[u8] = b"220 mail.example.org ESMTP\r\n";
	assert_eq!(check_smtp_banner(&mut line).await, Ok(Greeting::Ready));
}

#[tokio::test]
async fn an_smtp_421_for_another_reason_still_fails_the_probe() {
	let mut line: &[u8] = b"421 4.4.2 session time limit reached\r\n";
	assert!(check_smtp_banner(&mut line).await.is_err());
}

#[tokio::test]
async fn an_imap_listener_at_its_cap_is_alive() {
	let mut line: &[u8] = b"* BYE too many connections, try again later\r\n";
	assert!(check_imap_greeting(&mut line).await.is_ok());
	let mut line: &[u8] = b"* BYE too many connections from your address\r\n";
	assert!(check_imap_greeting(&mut line).await.is_ok());
}

#[tokio::test]
async fn an_imap_bye_for_another_reason_still_fails_the_probe() {
	let mut line: &[u8] = b"* BYE server shutting down\r\n";
	assert!(check_imap_greeting(&mut line).await.is_err());
}

#[tokio::test]
async fn a_managesieve_listener_at_its_cap_is_alive() {
	let mut line: &[u8] = b"BYE \"too many connections, try again later\"\r\n";
	assert!(check_sieve_greeting(&mut line).await.is_ok());
}

#[tokio::test]
async fn a_managesieve_bye_for_another_reason_still_fails_the_probe() {
	let mut line: &[u8] = b"BYE \"server shutting down\"\r\n";
	assert!(check_sieve_greeting(&mut line).await.is_err());
}

/// An IMAP listener allowed one connection, held by a loopback client, still
/// passes the probe: the probe is a loopback peer and gets a reserved place.
#[tokio::test]
async fn a_full_imap_listener_still_passes_the_probe() {
	let dir = tempfile::tempdir().expect("tempdir");
	let directory = DirectoryHandle::new(crate::smtp::directory::Directory::new(
		["example.org".to_string()],
		[("alice@example.org".to_string(), "alice".to_string())],
	));
	let (acceptor, _cert) = crate::tls::test_support::acceptor_and_cert();
	let server = crate::imap::server::Server::new(
		"mail.example.org",
		dir.keep(),
		directory,
		acceptor,
		crate::imap::server::TlsMode::StartTls,
	)
	.with_max_connections(1);
	let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
	let port = listener.local_addr().expect("addr").port();
	tokio::spawn(Arc::new(server).serve(listener));
	let held = connect(([127, 0, 0, 1], port).into()).await;
	assert!(held.refusal().is_none(), "the first client is admitted");
	let config = format!("kind = \"imap\"\naddr = \"127.0.0.1\"\nport = {port}\n");
	let listener: Listener = toml::from_str(&config).expect("listener parses");
	let results = probe_all(&[listener], None).await.expect("probe");
	assert_eq!(results.len(), 1);
	assert!(results[0].ok, "the probe fails: {:?}", results[0].error);
}

/// A listener that answers its refusal line and closes, as one at its cap
/// does, passes the probe.
#[tokio::test]
async fn a_refused_imap_listener_passes_the_probe() {
	let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
	let port = listener.local_addr().expect("addr").port();
	tokio::spawn(async move {
		let (mut stream, _) = listener.accept().await.expect("accept");
		let _ = stream
			.write_all(b"* BYE too many connections, try again later\r\n")
			.await;
	});
	let config = format!("kind = \"imap\"\naddr = \"127.0.0.1\"\nport = {port}\n");
	let listener: Listener = toml::from_str(&config).expect("listener parses");
	let results = probe_all(&[listener], None).await.expect("probe");
	assert!(
		results[0].ok,
		"a listener at its cap is alive: {:?}",
		results[0].error
	);
}

/// An SMTP listener allowed one connection, held by a loopback client, still
/// passes the probe: the probe is a loopback peer and gets a reserved place.
#[tokio::test]
async fn a_full_smtp_listener_still_passes_the_probe() {
	let sink: Arc<dyn crate::smtp::sink::MessageSink> =
		Arc::new(crate::smtp::sink::MemorySink::new());
	let server = crate::smtp::server::Server::new("mail.example.org", sink).with_max_connections(1);
	let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
	let port = listener.local_addr().expect("addr").port();
	tokio::spawn(Arc::new(server).serve(listener));
	let held = connect(([127, 0, 0, 1], port).into()).await;
	assert!(held.refusal().is_none(), "the first client is admitted");
	let config = format!("kind = \"smtp\"\naddr = \"127.0.0.1\"\nport = {port}\n");
	let listener: Listener = toml::from_str(&config).expect("listener parses");
	let results = probe_all(&[listener], None).await.expect("probe");
	assert!(results[0].ok, "the probe fails: {:?}", results[0].error);
}

/// A listener that refuses an SMTP connection because it is at its cap is
/// alive: the probe is ok, says so in its line, and marks it in the JSON.
#[tokio::test]
async fn a_refused_smtp_listener_is_alive_at_its_connection_limit() {
	let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
	let port = listener.local_addr().expect("addr").port();
	tokio::spawn(async move {
		let (mut stream, _) = listener.accept().await.expect("accept");
		let _ = stream
			.write_all(b"421 4.7.0 too many connections, try again later\r\n")
			.await;
	});
	let config = format!("kind = \"smtp\"\naddr = \"127.0.0.1\"\nport = {port}\n");
	let listener: Listener = toml::from_str(&config).expect("listener parses");
	let results = probe_all(&[listener], None).await.expect("probe");
	assert_eq!(results.len(), 1);
	assert!(
		results[0].ok,
		"a listener at its cap is alive: {:?}",
		results[0].error
	);
	assert!(results[0].at_limit, "the line is marked");
	let mut plain = Vec::new();
	render(&results, false, &mut plain);
	let plain = String::from_utf8(plain).expect("utf-8");
	assert!(plain.contains("at its connection limit"), "{plain}");
	let mut json = Vec::new();
	render(&results, true, &mut json);
	let json = String::from_utf8(json).expect("utf-8");
	assert!(json.contains("\"at_limit\": true"), "{json}");
}

/// A ManageSieve refusal with a leading space is read like the greeting, which
/// is trimmed before it is checked: it is at the limit too.
#[tokio::test]
async fn a_managesieve_refusal_with_a_leading_space_is_at_its_limit() {
	let mut line: &[u8] = b" BYE \"too many connections, try again later\"\r\n";
	assert_eq!(check_sieve_greeting(&mut line).await, Ok(Greeting::AtLimit));
}

#[tokio::test]
async fn a_pop3_listener_at_its_cap_answers_at_its_connection_limit() {
	let mut line: &[u8] = b"-ERR [SYS/TEMP] too many connections, try again later\r\n";
	assert_eq!(check_pop3_greeting(&mut line).await, Ok(Greeting::AtLimit));
	let mut line: &[u8] = b"-ERR [SYS/TEMP] too many connections from your address\r\n";
	assert_eq!(check_pop3_greeting(&mut line).await, Ok(Greeting::AtLimit));
}

#[tokio::test]
async fn a_pop3_err_for_another_reason_still_fails_the_probe() {
	let mut line: &[u8] = b"-ERR [SYS/TEMP] server shutting down\r\n";
	assert!(check_pop3_greeting(&mut line).await.is_err());
}
