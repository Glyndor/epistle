//! The handshake of a server that speaks TLS from the first byte.

use std::sync::{Arc, Mutex};

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};

use super::*;
use crate::queue::timeouts::Phase;
use crate::queue::tls_outcome::TlsOutcome;

/// What the relay was sent, a command line each.
type Seen = Arc<Mutex<Vec<String>>>;

/// An acceptor for `mail.example.org`, and the private authority that signed
/// its certificate, which the client is told to trust.
fn certified() -> (TlsAcceptor, CertificateDer<'static>) {
	let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("ca key");
	let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("ca");
	ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
	let ca = ca_params.self_signed(&ca_key).expect("ca cert");
	let issuer = rcgen::Issuer::new(ca_params, ca_key);
	let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("leaf key");
	let leaf = rcgen::CertificateParams::new(vec!["mail.example.org".to_string()])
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

/// Trust `root` on top of the public roots, on this thread.
fn trust(root: CertificateDer<'static>) {
	crate::queue::client::TEST_ROOTS.with(|extra| *extra.borrow_mut() = vec![root]);
}

/// An `EHLO` answer that names STARTTLS, which a client already inside TLS
/// does not send.
const OFFERS_STARTTLS: &[u8] = b"250-mail.example.org\r\n250-STARTTLS\r\n250 8BITMIME\r\n";

/// An `EHLO` answer that offers REQUIRETLS.
const OFFERS_REQUIRETLS: &[u8] = b"250-mail.example.org\r\n250-REQUIRETLS\r\n250 8BITMIME\r\n";

/// A relay inside TLS: greet, answer `EHLO` with `offers`, accept the
/// transaction with `250 queued`, and keep every command line it is sent.
async fn serve<S>(stream: S, offers: &'static [u8], seen: Seen)
where
	S: AsyncRead + AsyncWrite + Unpin,
{
	let mut lines = BufReader::new(stream);
	if lines
		.get_mut()
		.write_all(b"220 mail.example.org ESMTP\r\n")
		.await
		.is_err()
	{
		return;
	}
	let mut in_data = false;
	loop {
		let mut line = String::new();
		match lines.read_line(&mut line).await {
			Ok(0) | Err(_) => return,
			Ok(_) => {}
		}
		if in_data {
			if line == ".\r\n" {
				in_data = false;
				if lines.get_mut().write_all(b"250 queued\r\n").await.is_err() {
					return;
				}
			}
			continue;
		}
		let verb = line
			.split_whitespace()
			.next()
			.unwrap_or_default()
			.to_ascii_uppercase();
		seen.lock().expect("seen").push(line);
		let reply: &[u8] = match verb.as_str() {
			"EHLO" => offers,
			"DATA" => {
				in_data = true;
				b"354 go ahead\r\n"
			}
			"QUIT" => {
				let _ = lines.get_mut().write_all(b"221 bye\r\n").await;
				return;
			}
			"STARTTLS" => b"502 not here\r\n",
			_ => b"250 ok\r\n",
		};
		if lines.get_mut().write_all(reply).await.is_err() {
			return;
		}
	}
}

/// Deliver one message over implicit TLS to a relay answering `EHLO` with
/// `offers`. Gives whether every recipient was accepted, the trace, and what
/// the relay was sent.
async fn deliver_over_implicit(
	offers: &'static [u8],
	reqtls: bool,
) -> (Result<bool, DeliveryError>, Trace, Seen) {
	let (acceptor, root) = certified();
	trust(root);
	let (client, server) = tokio::io::duplex(64 * 1024);
	let seen = Seen::default();
	let record = Arc::clone(&seen);
	let relay = tokio::spawn(async move {
		if let Ok(tls) = acceptor.accept(server).await {
			serve(tls, offers, record).await;
		}
	});
	let mut trace = Trace {
		implicit_tls: true,
		..Trace::default()
	};
	let delivered = deliver_each(
		client,
		"mail.example.org",
		"mail.sender.example",
		"alice@sender.example",
		&["bob@example.org".to_string()],
		b"Subject: hi\r\n\r\nbody\r\n",
		false,
		reqtls,
		None,
		&TlsaRrset::Absent,
		OutboundTls::Strict,
		&mut trace,
	)
	.await
	.map(|results| results.iter().all(|(_, result)| result.is_ok()));
	let _ = relay.await;
	(delivered, trace, seen)
}

#[tokio::test(start_paused = true)]
async fn a_server_that_never_answers_the_handshake_is_given_up_on() {
	// The far end is kept open and never written to.
	let (client, _server) = tokio::io::duplex(64 * 1024);
	let mut trace = Trace {
		implicit_tls: true,
		..Trace::default()
	};
	let started = tokio::time::Instant::now();
	let result = deliver_each(
		client,
		"mail.example.org",
		"mail.sender.example",
		"alice@sender.example",
		&["bob@example.org".to_string()],
		b"Subject: hi\r\n\r\nbody\r\n",
		false,
		false,
		None,
		&TlsaRrset::Absent,
		OutboundTls::Strict,
		&mut trace,
	)
	.await;
	assert_eq!(
		result,
		Err(DeliveryError::Transient(
			"timed out after 60s waiting for the TLS handshake".into()
		))
	);
	assert_eq!(started.elapsed(), crate::queue::timeouts::TLS_HANDSHAKE);
}

#[tokio::test]
async fn a_starttls_offer_inside_implicit_tls_is_never_taken() {
	let (delivered, _trace, seen) = deliver_over_implicit(OFFERS_STARTTLS, false).await;
	assert_eq!(delivered, Ok(true));
	let commands = seen.lock().expect("seen");
	assert!(
		commands
			.iter()
			.all(|line| !line.to_ascii_uppercase().starts_with("STARTTLS")),
		"{commands:?}"
	);
}

#[tokio::test]
async fn requiretls_over_implicit_tls_is_named_in_mail_from() {
	let (delivered, _trace, seen) = deliver_over_implicit(OFFERS_REQUIRETLS, true).await;
	assert_eq!(delivered, Ok(true));
	let commands = seen.lock().expect("seen");
	assert!(
		commands
			.iter()
			.any(|line| line.starts_with("MAIL FROM:") && line.ends_with(" REQUIRETLS\r\n")),
		"{commands:?}"
	);
}

#[tokio::test]
async fn a_delivery_over_implicit_tls_records_the_version_cipher_and_success() {
	let (delivered, trace, _seen) = deliver_over_implicit(OFFERS_STARTTLS, false).await;
	assert_eq!(delivered, Ok(true));
	let (version, cipher) = trace.facts.tls.expect("an encrypted session");
	assert_eq!(version, "TLSv1_3");
	assert!(cipher.starts_with("TLS13_"), "{cipher}");
	assert_eq!(trace.tls, Some(TlsOutcome::Success));
}

#[tokio::test(start_paused = true)]
async fn a_relay_that_completes_the_handshake_and_never_greets_is_given_up_on() {
	let (acceptor, root) = certified();
	trust(root);
	let (client, server) = tokio::io::duplex(64 * 1024);
	let seen = Seen::default();
	let record = Arc::clone(&seen);
	// The relay completes the handshake, then keeps what it is sent and never
	// answers.
	let _relay = tokio::spawn(async move {
		let Ok(mut tls) = acceptor.accept(server).await else {
			return;
		};
		let mut chunk = [0u8; 1024];
		while let Ok(read @ 1..) = tls.read(&mut chunk).await {
			let text = String::from_utf8_lossy(&chunk[..read]).into_owned();
			record.lock().expect("seen").push(text);
		}
	});
	let mut trace = Trace {
		implicit_tls: true,
		..Trace::default()
	};
	let started = tokio::time::Instant::now();
	let result = deliver_each(
		client,
		"mail.example.org",
		"mail.sender.example",
		"alice@sender.example",
		&["bob@example.org".to_string()],
		b"Subject: hi\r\n\r\nbody\r\n",
		false,
		false,
		None,
		&TlsaRrset::Absent,
		OutboundTls::Strict,
		&mut trace,
	)
	.await;
	assert_eq!(result, Err(Phase::Greeting.timed_out()));
	assert_eq!(started.elapsed(), Phase::Greeting.limit());
	assert!(
		seen.lock().expect("seen").is_empty(),
		"no EHLO before the greeting"
	);
}
