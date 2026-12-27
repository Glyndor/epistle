//! REQUIRETLS on the next hop (RFC 8689 section 4.2): the server must offer
//! it after STARTTLS, and the mail transaction then carries the parameter.

use super::tls::acceptor_and_leaf;
use super::*;
use crate::config::OutboundTls;
use crate::dane::tlsa::TlsaRecord;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};
use tokio_rustls::TlsAcceptor;

/// A server that offers STARTTLS, upgrades, and records the commands of the
/// transaction. After STARTTLS it offers REQUIRETLS only when `offers` says
/// so. Returns the commands it read after EHLO.
async fn mock_server(
	acceptor: TlsAcceptor,
	stream: DuplexStream,
	offers: bool,
	eight_bit: bool,
) -> Vec<String> {
	let mut plain = BufReader::new(stream);
	let mut line = String::new();
	if plain
		.get_mut()
		.write_all(b"220 mail.example.org ESMTP\r\n")
		.await
		.is_err()
		|| plain.read_line(&mut line).await.unwrap_or(0) == 0
		|| plain
			.get_mut()
			.write_all(b"250-mail.example.org\r\n250 STARTTLS\r\n")
			.await
			.is_err()
	{
		return Vec::new();
	}
	line.clear();
	if plain.read_line(&mut line).await.unwrap_or(0) == 0
		|| plain
			.get_mut()
			.write_all(b"220 go ahead\r\n")
			.await
			.is_err()
	{
		return Vec::new();
	}
	// The client waits for the 220 before its handshake, so nothing of the
	// TLS exchange sits in the read buffer.
	let Ok(stream) = acceptor.accept(plain.into_inner()).await else {
		return Vec::new();
	};
	let mut tls = BufReader::new(stream);
	line.clear();
	let mut ehlo = String::from("250-mail.example.org\r\n");
	if eight_bit {
		ehlo.push_str("250-8BITMIME\r\n");
	}
	ehlo.push_str(if offers {
		"250 REQUIRETLS\r\n"
	} else {
		"250 ok\r\n"
	});
	if tls.read_line(&mut line).await.unwrap_or(0) == 0
		|| tls.get_mut().write_all(ehlo.as_bytes()).await.is_err()
	{
		return Vec::new();
	}
	let mut seen = Vec::new();
	let mut in_data = false;
	loop {
		line.clear();
		if tls.read_line(&mut line).await.unwrap_or(0) == 0 {
			break;
		}
		let command = line.trim_end().to_string();
		if in_data {
			if command == "." {
				in_data = false;
				let _ = tls.get_mut().write_all(b"250 queued\r\n").await;
			}
			continue;
		}
		seen.push(command.clone());
		let reply: &[u8] = match command.as_str() {
			"DATA" => {
				in_data = true;
				b"354 send it\r\n"
			}
			"QUIT" => b"221 bye\r\n",
			_ => b"250 ok\r\n",
		};
		let _ = tls.get_mut().write_all(reply).await;
		if command == "QUIT" {
			break;
		}
	}
	seen
}

/// `deliver_each` with TLS mandated and `reqtls` as given, against a server
/// that offers REQUIRETLS after STARTTLS or not. The server is authenticated
/// by a DANE-EE record, so its self-signed certificate is accepted.
async fn deliver_asking(
	offers: bool,
	reqtls: bool,
) -> (Result<Vec<RecipientResult>, DeliveryError>, Vec<String>) {
	let (acceptor, leaf) = acceptor_and_leaf();
	let digest = ring::digest::digest(&ring::digest::SHA256, &leaf)
		.as_ref()
		.to_vec();
	deliver_under(
		acceptor,
		digest,
		offers,
		reqtls,
		b"Subject: hi\r\n\r\nbody\r\n",
		false,
	)
	.await
}

/// `deliver_each` with TLS mandated, `reqtls` and the given `data`, against a
/// server that serves `acceptor`. `digest` is the SHA-256 of the DANE-EE
/// record the caller publishes; a digest that is not the served certificate's
/// is a mismatch.
async fn deliver_under(
	acceptor: TlsAcceptor,
	digest: Vec<u8>,
	offers: bool,
	reqtls: bool,
	data: &[u8],
	eight_bit: bool,
) -> (Result<Vec<RecipientResult>, DeliveryError>, Vec<String>) {
	let record = TlsaRecord::from_parts(3, 0, 1, digest).expect("tlsa record");
	let (client, server) = tokio::io::duplex(64 * 1024);
	let peer = tokio::spawn(mock_server(acceptor, server, offers, eight_bit));
	let result = deliver_each(
		client,
		"mail.example.org",
		"mail.sender.example",
		"alice@sender.example",
		&["bob@example.org".to_string()],
		data,
		true,
		reqtls,
		None,
		&TlsaRrset::Usable(vec![record]),
		OutboundTls::Strict,
		&mut Trace::default(),
	)
	.await;
	(result, peer.await.expect("server"))
}

#[tokio::test]
async fn the_mail_command_carries_requiretls_when_the_server_offers_it() {
	let (result, seen) = deliver_asking(true, true).await;
	assert!(result.is_ok(), "{result:?}");
	assert!(
		seen.contains(&"MAIL FROM:<alice@sender.example> REQUIRETLS".to_string()),
		"{seen:?}"
	);
}

#[tokio::test]
async fn a_server_that_does_not_offer_requiretls_is_not_sent_the_message() {
	let (result, seen) = deliver_asking(false, true).await;
	assert!(
		matches!(&result, Err(DeliveryError::Transient(text)) if text.starts_with("4.7.30 ")),
		"{result:?}"
	);
	assert!(
		!seen.iter().any(|line| line.starts_with("MAIL FROM")),
		"{seen:?}"
	);
}

/// A request for REQUIRETLS checks the certificate by PKIX even when the caller
/// did not mandate TLS and the mode is opportunistic: a self-signed certificate
/// that no trust anchor vouches for is refused, and nothing is sent.
#[tokio::test]
async fn a_requiretls_request_verifies_the_certificate_in_opportunistic_mode() {
	let (acceptor, _leaf) = acceptor_and_leaf();
	let (client, server) = tokio::io::duplex(64 * 1024);
	let peer = tokio::spawn(mock_server(acceptor, server, true, false));
	let result = deliver_each(
		client,
		"mail.example.org",
		"mail.sender.example",
		"alice@sender.example",
		&["bob@example.org".to_string()],
		b"Subject: hi\r\n\r\nbody\r\n",
		false,
		true,
		None,
		&TlsaRrset::Absent,
		OutboundTls::Opportunistic,
		&mut Trace::default(),
	)
	.await;
	let seen = peer.await.expect("server");
	assert!(
		matches!(&result, Err(DeliveryError::Transient(text)) if text.starts_with("4.7.5 ")),
		"{result:?}"
	);
	assert!(
		!seen.iter().any(|line| line.starts_with("MAIL FROM")),
		"{seen:?}"
	);
}

/// Without the request, a server that lacks REQUIRETLS is delivered to as
/// before, and MAIL carries no parameter.
#[tokio::test]
async fn without_the_request_the_parameter_is_not_sent() {
	let (result, seen) = deliver_asking(false, false).await;
	assert!(result.is_ok(), "{result:?}");
	assert!(
		seen.contains(&"MAIL FROM:<alice@sender.example>".to_string()),
		"{seen:?}"
	);
}

/// A TLSA record that matches none of the served certificate's digests is a
/// mismatch: the request fails as transient and no `MAIL FROM` is sent.
#[tokio::test]
async fn a_tlsa_mismatch_under_requiretls_sends_no_mail_command() {
	let (acceptor, _leaf) = acceptor_and_leaf();
	let (result, seen) = deliver_under(
		acceptor,
		vec![0; 32],
		true,
		true,
		b"Subject: hi\r\n\r\nbody\r\n",
		false,
	)
	.await;
	assert!(
		matches!(&result, Err(DeliveryError::Transient(text)) if text.starts_with("4.7.5 ")),
		"{result:?}"
	);
	assert!(
		!seen.iter().any(|line| line.starts_with("MAIL FROM")),
		"{seen:?}"
	);
}

/// An 8-bit body under REQUIRETLS declares both parameters on `MAIL FROM`,
/// in that order.
#[tokio::test]
async fn an_eight_bit_body_under_requiretls_declares_both_parameters() {
	let (acceptor, leaf) = acceptor_and_leaf();
	let digest = ring::digest::digest(&ring::digest::SHA256, &leaf)
		.as_ref()
		.to_vec();
	let (_result, seen) = deliver_under(
		acceptor,
		digest,
		true,
		true,
		b"Subject: hi\r\n\r\nbody \x80\r\n",
		true,
	)
	.await;
	assert!(
		seen.contains(&"MAIL FROM:<alice@sender.example> BODY=8BITMIME REQUIRETLS".to_string()),
		"{seen:?}"
	);
}
