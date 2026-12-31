//! A relay that speaks TLS from the first byte (RFC 8314, port 465): the
//! handshake comes before the greeting, the certificate must verify, and
//! nothing is ever sent in clear.

use std::sync::Mutex;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};

use super::super::base::DownConnector;
use super::*;
use crate::config::OutboundTls;
use crate::smtp::session::AcceptedMessage;

/// A message of one recipient, with or without REQUIRETLS.
fn message(require_tls: bool) -> AcceptedMessage {
	AcceptedMessage {
		reverse_path: "alice@sender.example".into(),
		recipients: vec!["bob@remote.example".to_string()],
		data: b"Subject: hi\r\n\r\nbody\r\n".to_vec(),
		require_tls,
		mailbox: None,
		tlsrpt_verified: false,
		sender_verified: false,
		no_dsn: Vec::new(),
	}
}

/// What a fake relay was sent, a line each.
type Seen = Arc<Mutex<Vec<String>>>;

/// An acceptor for `127.0.0.1` and the authority that signed its certificate.
fn certificate() -> (TlsAcceptor, CertificateDer<'static>) {
	let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("ca key");
	let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("ca");
	ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
	let ca = ca_params.self_signed(&ca_key).expect("ca cert");
	let issuer = rcgen::Issuer::new(ca_params, ca_key);
	let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("leaf key");
	let leaf = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()])
		.expect("leaf")
		.signed_by(&key, &issuer)
		.expect("signed leaf");
	crate::tls::ensure_crypto_provider();
	let config = ServerConfig::builder()
		.with_no_client_auth()
		.with_single_cert(
			vec![leaf.der().clone()],
			PrivateKeyDer::try_from(key.serialize_der()).expect("key der"),
		)
		.expect("server config");
	(TlsAcceptor::from(Arc::new(config)), ca.der().clone())
}

/// Trust `roots` on top of the public ones, on this thread.
fn trust(roots: Vec<CertificateDer<'static>>) {
	crate::queue::client::TEST_ROOTS.with(|extra| *extra.borrow_mut() = roots);
}

/// The `EHLO` answer of the relay. It names STARTTLS, which a client that is
/// inside TLS already does not send.
const OFFERS: &[u8] = b"250-relay\r\n250-STARTTLS\r\n250 AUTH PLAIN\r\n";

/// Start a relay on a free port: inside TLS with an `acceptor`, in clear
/// without one.
async fn relay(acceptor: Option<TlsAcceptor>) -> (u16, Seen) {
	relay_offering(acceptor, OFFERS).await
}

/// [`relay`] that answers `EHLO` with `offers`.
async fn relay_offering(acceptor: Option<TlsAcceptor>, offers: &'static [u8]) -> (u16, Seen) {
	let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
	let port = listener.local_addr().expect("addr").port();
	let seen = Seen::default();
	let record = Arc::clone(&seen);
	tokio::spawn(async move {
		while let Ok((stream, _)) = listener.accept().await {
			let seen = Arc::clone(&record);
			match acceptor.clone() {
				Some(acceptor) => {
					tokio::spawn(async move {
						if let Ok(tls) = acceptor.accept(stream).await {
							serve(tls, offers, seen).await;
						}
					});
				}
				None => {
					tokio::spawn(greet_in_clear(stream, seen));
				}
			}
		}
	});
	(port, seen)
}

/// Greet in clear and keep every byte the client sends.
async fn greet_in_clear(mut stream: TcpStream, seen: Seen) {
	if stream.write_all(b"220 relay ready\r\n").await.is_err() {
		return;
	}
	let mut chunk = [0u8; 1024];
	while let Ok(read @ 1..) = stream.read(&mut chunk).await {
		let text = String::from_utf8_lossy(&chunk[..read]).into_owned();
		seen.lock().expect("seen").push(text);
	}
}

/// Speak the server side of one submission, without REQUIRETLS.
async fn serve<S>(stream: S, offers: &'static [u8], seen: Seen)
where
	S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
	let mut stream = BufReader::new(stream);
	let mut reply: &[u8] = b"220 relay ready\r\n";
	let mut in_data = false;
	let mut line = String::new();
	loop {
		if !reply.is_empty()
			&& (stream.write_all(reply).await.is_err() || stream.flush().await.is_err())
		{
			return;
		}
		line.clear();
		if stream.read_line(&mut line).await.unwrap_or(0) == 0 {
			return;
		}
		let command = line.trim_end();
		if in_data {
			in_data = command != ".";
			reply = if in_data { b"" } else { b"250 queued\r\n" };
			continue;
		}
		seen.lock().expect("seen").push(command.to_string());
		reply = if command.starts_with("EHLO") {
			offers
		} else if command.starts_with("AUTH") {
			b"235 ok\r\n"
		} else if command == "DATA" {
			in_data = true;
			b"354 go ahead\r\n"
		} else if command == "QUIT" {
			b"221 bye\r\n"
		} else {
			b"250 ok\r\n"
		};
	}
}

/// An implicit TLS rule with credentials for the relay at `port`.
fn rule(port: u16, password: &str, extra: &str) -> crate::config::Transport {
	toml::from_str(&format!(
		"kind = \"relay\"\nhost = \"127.0.0.1\"\nport = {port}\ntls = \"implicit\"\n\
		 username = \"mailer\"\npassword = \"{password}\"\n{extra}"
	))
	.expect("the rule parses")
}

/// A worker holding `message`, which hands everything to `rule`.
fn worker(
	dir: &std::path::Path,
	rule: crate::config::Transport,
	message: &AcceptedMessage,
) -> Worker {
	let spool = FsSpool::open(dir).expect("open spool");
	spool
		.store(message, None, &std::collections::BTreeMap::new())
		.expect("store");
	Worker::new(spool, Arc::new(DownConnector), "mail.sender.example").with_transports(vec![rule])
}

/// Run one pass that must leave the message waiting, and give its reason.
async fn deferred(worker: &Worker) -> String {
	assert_eq!(worker.pass().await.expect("pass"), 0);
	let ids = worker.spool.list().expect("list");
	assert_eq!(ids.len(), 1, "the message waits in the queue");
	worker
		.spool
		.load_envelope(ids[0])
		.expect("envelope")
		.last_error
		.expect("a reason")
}

/// Whether the relay was authenticated to and given the message, all of it
/// without a STARTTLS.
fn assert_submitted(seen: &Seen, password: &str) {
	use base64::Engine;
	let token = base64::engine::general_purpose::STANDARD.encode(format!("\0mailer\0{password}"));
	let seen = seen.lock().expect("seen");
	assert_eq!(
		seen.first().map(String::as_str),
		Some("EHLO mail.sender.example")
	);
	assert!(seen.contains(&format!("AUTH PLAIN {token}")), "{seen:?}");
	assert!(seen.iter().any(|line| line == "DATA"), "{seen:?}");
	assert!(!seen.iter().any(|line| line == "STARTTLS"), "{seen:?}");
}

#[tokio::test]
async fn an_implicit_tls_relay_gets_the_message_with_auth() {
	let (acceptor, ca) = certificate();
	trust(vec![ca]);
	let (port, seen) = relay(Some(acceptor)).await;
	let password = crate::test_support::fixtures::fresh_secret();
	let dir = tempfile::tempdir().expect("tempdir");
	let worker = worker(dir.path(), rule(port, &password, ""), &message(false));

	assert_eq!(worker.pass().await.expect("pass"), 1);
	assert!(worker.spool.list().expect("list").is_empty());
	assert_submitted(&seen, &password);
}

/// Not even the opportunistic outbound mode accepts a certificate nobody
/// vouches for.
#[tokio::test]
async fn a_certificate_that_does_not_verify_defers_the_message() {
	let (acceptor, _ca) = certificate();
	trust(Vec::new());
	let (port, seen) = relay(Some(acceptor)).await;
	let password = crate::test_support::fixtures::fresh_secret();
	let dir = tempfile::tempdir().expect("tempdir");
	let worker = worker(dir.path(), rule(port, &password, ""), &message(false))
		.with_outbound_tls(OutboundTls::Opportunistic);

	let reason = deferred(&worker).await;
	assert!(reason.starts_with("4.7.5 "), "{reason}");
	assert!(seen.lock().expect("seen").is_empty());
}

#[tokio::test]
async fn a_greeting_in_clear_defers_and_nothing_is_said_in_clear() {
	let (port, seen) = relay(None).await;
	let password = crate::test_support::fixtures::fresh_secret();
	let dir = tempfile::tempdir().expect("tempdir");
	let worker = worker(dir.path(), rule(port, &password, ""), &message(false));

	let reason = deferred(&worker).await;
	assert!(reason.starts_with("4.7.5 "), "{reason}");
	let sent = seen.lock().expect("seen").concat();
	assert!(!sent.contains("EHLO") && !sent.contains("AUTH"), "{sent:?}");
}

#[tokio::test]
async fn requiretls_is_asked_of_an_implicit_tls_relay_too() {
	let (acceptor, ca) = certificate();
	trust(vec![ca]);
	let (port, seen) = relay(Some(acceptor)).await;
	let password = crate::test_support::fixtures::fresh_secret();
	let dir = tempfile::tempdir().expect("tempdir");
	let worker = worker(dir.path(), rule(port, &password, ""), &message(true));

	let reason = deferred(&worker).await;
	assert!(reason.starts_with("4.7.30 "), "{reason}");
	let seen = seen.lock().expect("seen");
	assert!(
		!seen.iter().any(|line| line.starts_with("MAIL")),
		"{seen:?}"
	);
}

#[tokio::test]
async fn requiretls_offered_inside_implicit_tls_goes_in_mail_from() {
	let (acceptor, ca) = certificate();
	trust(vec![ca]);
	let offers = b"250-relay\r\n250-REQUIRETLS\r\n250 AUTH PLAIN\r\n";
	let (port, seen) = relay_offering(Some(acceptor), offers).await;
	let password = crate::test_support::fixtures::fresh_secret();
	let dir = tempfile::tempdir().expect("tempdir");
	let worker = worker(dir.path(), rule(port, &password, ""), &message(true));

	assert_eq!(worker.pass().await.expect("pass"), 1);
	let seen = seen.lock().expect("seen");
	assert!(
		seen.iter()
			.any(|line| line.starts_with("MAIL FROM:") && line.ends_with(" REQUIRETLS")),
		"{seen:?}"
	);
}

/// A SOCKS5 proxy that records the target asked for and tunnels to the relay
/// on the loopback port it names.
async fn socks_proxy() -> (String, Seen) {
	let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
	let address = listener.local_addr().expect("addr").to_string();
	let asked = Seen::default();
	let record = Arc::clone(&asked);
	tokio::spawn(async move {
		let (mut client, _) = listener.accept().await.expect("accept");
		let mut greeting = [0u8; 3];
		client.read_exact(&mut greeting).await.expect("greeting");
		client.write_all(&[0x05, 0x00]).await.expect("method");
		let mut head = [0u8; 5];
		client.read_exact(&mut head).await.expect("request");
		let mut rest = vec![0u8; usize::from(head[4]) + 2];
		client.read_exact(&mut rest).await.expect("target");
		let (host, port) = rest.split_at(usize::from(head[4]));
		let target = format!(
			"{}:{}",
			String::from_utf8_lossy(host),
			u16::from_be_bytes([port[0], port[1]])
		);
		record.lock().expect("asked").push(target.clone());
		let mut relay = TcpStream::connect(target).await.expect("relay");
		client
			.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
			.await
			.expect("reply");
		let _ = tokio::io::copy_bidirectional(&mut client, &mut relay).await;
	});
	(address, asked)
}

#[tokio::test]
async fn implicit_tls_runs_through_a_socks_proxy() {
	let (acceptor, ca) = certificate();
	trust(vec![ca]);
	let (port, seen) = relay(Some(acceptor)).await;
	let (proxy, asked) = socks_proxy().await;
	let password = crate::test_support::fixtures::fresh_secret();
	let dir = tempfile::tempdir().expect("tempdir");
	let worker = worker(
		dir.path(),
		rule(port, &password, &format!("socks_proxy = \"{proxy}\"")),
		&message(false),
	);

	assert_eq!(worker.pass().await.expect("pass"), 1);
	assert_eq!(*asked.lock().expect("asked"), [format!("127.0.0.1:{port}")]);
	assert_submitted(&seen, &password);
}

#[tokio::test]
async fn a_refused_auth_over_implicit_tls_holds_the_relay() {
	let (acceptor, ca) = certificate();
	trust(vec![ca]);
	let offers = b"250-relay\r\n250 AUTH PLAIN\r\n";
	let (port, seen) = relay_refusing(acceptor, offers).await;
	let password = crate::test_support::fixtures::fresh_secret();
	let dir = tempfile::tempdir().expect("tempdir");
	let rule = rule(port, &password, "");
	let held = crate::queue::destination::Destination::relay(&rule.hold_name());
	let worker = worker(dir.path(), rule, &message(false));

	let reason = deferred(&worker).await;

	assert_eq!(reason, "relay authentication failed: 535 5.7.8");
	let holds = crate::queue::backoff::Holds::read(&worker.spool).expect("holds");
	assert!(holds.recorded(&held).is_some());
	assert!(
		!seen
			.lock()
			.expect("seen")
			.iter()
			.any(|line| line.starts_with("MAIL"))
	);
}

/// A handshake that stops is retried, and holds nothing.
#[tokio::test]
async fn a_handshake_that_fails_is_retried_without_a_hold() {
	let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
	let port = listener.local_addr().expect("addr").port();
	tokio::spawn(async move {
		while let Ok((stream, _)) = listener.accept().await {
			drop(stream);
		}
	});
	let password = crate::test_support::fixtures::fresh_secret();
	let dir = tempfile::tempdir().expect("tempdir");
	let rule = rule(port, &password, "");
	let held = crate::queue::destination::Destination::relay(&rule.hold_name());
	let worker = worker(dir.path(), rule, &message(false));

	let reason = deferred(&worker).await;

	assert!(reason.starts_with("4.7.5 "), "{reason}");
	let holds = crate::queue::backoff::Holds::read(&worker.spool).expect("holds");
	assert!(holds.recorded(&held).is_none());
}

/// A relay inside TLS that answers `EHLO` with `offers` and refuses `AUTH`.
async fn relay_refusing(acceptor: TlsAcceptor, offers: &'static [u8]) -> (u16, Seen) {
	let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
	let port = listener.local_addr().expect("addr").port();
	let seen = Seen::default();
	let record = Arc::clone(&seen);
	tokio::spawn(async move {
		while let Ok((stream, _)) = listener.accept().await {
			let Ok(tls) = acceptor.accept(stream).await else {
				continue;
			};
			let mut stream = BufReader::new(tls);
			let mut reply: &[u8] = b"220 relay ready\r\n";
			let mut line = String::new();
			while stream.write_all(reply).await.is_ok() && stream.flush().await.is_ok() {
				line.clear();
				if stream.read_line(&mut line).await.unwrap_or(0) == 0 {
					break;
				}
				let command = line.trim_end();
				record.lock().expect("seen").push(command.to_string());
				reply = match command.starts_with("EHLO") {
					true => offers,
					false => b"535 5.7.8 no\r\n",
				};
			}
		}
	});
	(port, seen)
}
